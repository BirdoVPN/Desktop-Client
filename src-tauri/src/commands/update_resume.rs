//! Resume the VPN session an update ended (MR-1861).
//!
//! An update ends the running app. The in-app updater ends the session and
//! exits for the installer (`updater::install_update`, W1-004). A manual
//! installer stops the app itself: the template's `CheckIfAppIsRunning` (and
//! nsis-hooks.nsh's `BIRDO_STOP_APP_IF_RUNNING`, the same call) asks Restart
//! Manager to shut it down, which reaches the app as WM_ENDSESSION. Either way
//! the installer then starts the new version, and with Auto-Connect off — the
//! default — a user who was protected came back DISCONNECTED, kill switch and
//! all, until they reconnected by hand (device test 2026-10-07, 1.4.46 on
//! Windows, row 1b).
//!
//! So the session on record is written down as the app is ended for an
//! update, and the first start of the new version puts it back:
//!
//! - The in-app updater records it before it ends the session ([`record`]),
//!   on every platform; the macOS/Linux restart into the installed update
//!   finds that record. The old version runs on until that restart, and a
//!   session begun meanwhile is recorded in its place as the restart ends it
//!   (`updater::end_session_to_restart`, MR-3350 / MR-3170).
//! - On WINDOWS ONLY, an exit that skips the teardown records the session
//!   still on record ([`record_if_exit_kept_the_session`], from `main.rs`):
//!   Restart Manager's WM_ENDSESSION, which tao turns straight into
//!   `RunEvent::Exit` with no `ExitRequested` (tao 0.37, event_loop.rs). Not
//!   while Windows itself is shutting down or signing out: that is no update.
//!   Not on macOS, where a plain Quit takes the same path (Cmd+Q, the Dock's
//!   Quit and logout reach `RunEvent::Exit` through applicationWillTerminate,
//!   with no `ExitRequested`): a user who quits has chosen to end the session.
//!   So a manual DMG or .deb upgrade does not resume; only the in-app one
//!   does.
//! - Every other end of a session — Disconnect, Quit, sign-out, an expired
//!   sign-in — and an install that failed throw the record away ([`discard`],
//!   from `session::end_session` and `install_update`), and nothing is
//!   recorded again until a new session is on record ([`session_started`]):
//!   a WM_ENDSESSION landing while that teardown runs must not write back the
//!   session the user just ended. A user who chose to be disconnected is never
//!   connected again by it. A sign-in typed in by hand discards it too: the
//!   session belonged to whoever was signed in before.
//! - A quit leaves a record on disk that this run could not read at its start
//!   ([`discard_at_exit`], MR-3661). An app that runs as root records its
//!   session as root, and the restart into the installed update runs as the
//!   user: it can neither read that record nor bring the session back, and
//!   quitting it, to start BirdoVPN as root again, ends no session. The start
//!   as root finds the record then, under the limits below.
//!
//! At start ([`load_at_start`]) the record is read and DELETED (one exception
//! below): it is used once, and one that cannot be deleted, or is larger than
//! [`MAX_RECORD_BYTES`], is not used. It is kept for the UI only when a
//! DIFFERENT version wrote it — the app was updated in between; the version in
//! the record is the "last run" version — and it is at most [`MAX_AGE_SECS`]
//! old, so a record left by a crash, a shutdown or an install that never
//! finished cannot connect anyone later. "Different" is plain inequality: a
//! downgrade resumes too. The uninstaller stops a running app the same way
//! (PREUNINSTALL), so an uninstall while connected leaves a record as well:
//! "Delete the application data" removes it, a reinstall of the same version
//! does not use it, anything after the hour drops it, and a reinstall of
//! another version within the hour resumes the session, as an update would.
//!
//! One record is left on disk: this version's own, signed (below) and not an
//! hour old yet. The start that reads it may have come BEFORE the update went
//! in. The Windows installer waits for the exe, up to half a minute (MR-3027),
//! and whoever opens BirdoVPN meanwhile starts the old version once more. That
//! start uses nothing, and leaves the record for the start after the update.
//! Nor does the record stay for ever: a new
//! session, every end of one but an update's, and the first start after the
//! hour remove it.
//!
//! MR-3026, Windows: an in-app update the installer could not finish ends the
//! app all the same, and the installer then starts the OLD version again. It
//! leaves a note that says so (`protected_dir::take_failed_update`, in a key
//! only an administrator can write). With that note, and only with it, this
//! start of the SAME version counts as the update's too, and the session comes
//! back; the age limit, the signature and the one use are as above. A crash, a
//! shutdown or a Quit leaves no note. The note is used once, whatever the
//! record says, and the UI tells the user that the update was not installed
//! ([`take_failed_update`]).
//!
//! MR-3065, Windows: an install that could not remove an older (MSI-era)
//! version says so. An in-app update cannot show a message box without holding
//! up the restart, so it asks this start to tell the user instead
//! (`protected_dir::take_old_version_notice`), once
//! ([`take_old_version_left`]).
//!
//! The UI takes it once ([`take_update_resume`]) from the session controller,
//! which exists only signed in and past the consent screen: this never signs
//! anyone in, and never reaches the API before consent (D7). It connects with
//! the ordinary connect commands, so the session comes back with the saved
//! settings and the kill switch armed exactly as on any connect.
//!
//! The record names the server (for Multi-Hop, the entry and the exit), as
//! `preferred_server_id` in settings.json already does, and lives from one
//! update to the next start, or to the one after a start that came too early.
//!
//! MR-1933: it is SIGNED, with the settings key (`settings::existing_signing_keys`,
//! which on Windows lives where no unelevated process can read it, MR-1721),
//! and a record that does not verify is deleted unused. It sits in the user's
//! data folder, which any process of theirs can write, and it makes the
//! elevated app connect with no click: unsigned, a planted one could start a
//! session the user never asked for, to a server of the planter's choosing.
//! The MAC is over a label and the record (`MAC_LABEL`), so no other value the
//! key signs can pass for one. No key yet (a fresh install that never saved a
//! setting) means nothing is recorded: one is never minted here, which on
//! Windows would end the settings migration before it ran. A record written by
//! 1.4.47, the one build that wrote them unsigned, is dropped, so the update
//! FROM 1.4.47 does not resume.
//!
//! It is read and deleted through checked handles (`utils::safe_fs`, MR-1945):
//! the folder is the user's, and the app runs elevated.

use std::fs;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{LazyLock, Mutex};

use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use tauri::{AppHandle, Manager};

use crate::commands::session::ConnectTarget;
use crate::utils::safe_fs::OwnedDir;
use crate::vpn::AutoReconnectService;

/// Beside the logs, under `<data_dir>/BirdoVPN`, so the uninstaller's "Delete
/// the application data" removes it with them (nsis-hooks.nsh, D-23).
const FILE_NAME: &str = "resume-after-update.json";

/// How old a record may be and still be acted on. An update takes minutes;
/// past an hour the user has been disconnected long enough to have noticed,
/// and a connect nobody asked for is the bigger surprise.
pub const MAX_AGE_SECS: i64 = 60 * 60;

/// A record is a few hundred bytes; anything larger is not ours and is
/// deleted unread.
pub const MAX_RECORD_BYTES: u64 = 4 * 1024;

/// This build's version, which a record's is compared with.
const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Where the session was. `ResumeTarget` in `src/lib/ipc.ts` reads this shape.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum ResumeTarget {
    SingleHop { server_id: String },
    MultiHop { entry_id: String, exit_id: String },
}

impl ResumeTarget {
    pub(crate) fn of(target: &ConnectTarget) -> Self {
        match target {
            ConnectTarget::SingleHop { server_id, .. } => Self::SingleHop {
                server_id: server_id.clone(),
            },
            ConnectTarget::MultiHop { entry_id, exit_id } => Self::MultiHop {
                entry_id: entry_id.clone(),
                exit_id: exit_id.clone(),
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Record {
    /// The version that was running when the update began.
    version: String,
    /// When, in seconds since the epoch.
    written_at: i64,
    target: ResumeTarget,
}

/// What is on disk (MR-1933): the record and its HMAC-SHA256, hex.
#[derive(Debug, Serialize, Deserialize)]
struct SignedRecord {
    record: Record,
    hmac: String,
}

/// Prefixed to the record's JSON under the MAC, so nothing else the settings
/// key signs (settings.json itself) can pass for a record.
const MAC_LABEL: &[u8] = b"BirdoVPN update-resume record v1\n";

/// The keys a record may be signed and verified with: the settings key, as
/// `settings::existing_signing_keys` gives it (a test's own in the tests).
type Keys = Box<dyn Fn() -> Vec<Vec<u8>> + Send + Sync>;

fn mac(record: &Record, key: &[u8]) -> Option<Hmac<Sha256>> {
    let json = serde_json::to_vec(record).ok()?;
    let mut mac = Hmac::<Sha256>::new_from_slice(key).ok()?;
    mac.update(MAC_LABEL);
    mac.update(&json);
    Some(mac)
}

/// `record`, signed with the first of `keys`; `None` without one.
fn sign(record: Record, keys: &[Vec<u8>]) -> Option<SignedRecord> {
    let hmac = hex::encode(mac(&record, keys.first()?)?.finalize().into_bytes());
    Some(SignedRecord { record, hmac })
}

/// Whether one of `keys` signed `signed` (constant-time comparison).
fn verifies(signed: &SignedRecord, keys: &[Vec<u8>]) -> bool {
    let Ok(expected) = hex::decode(&signed.hmac) else {
        return false;
    };
    keys.iter()
        .any(|key| mac(&signed.record, key).is_some_and(|mac| mac.verify_slice(&expected).is_ok()))
}

impl Record {
    /// Whether a start of `version` at `now` may act on it: the app was
    /// updated since, or the update failed (MR-3026), and not long ago.
    fn resumable(&self, version: &str, now: i64, update_failed: bool) -> bool {
        (self.version != version || update_failed) && self.fresh(now)
    }

    /// Whether it is recent enough to act on. A record from the future (the
    /// clock moved back) is not trusted either.
    fn fresh(&self, now: i64) -> bool {
        (0..=MAX_AGE_SECS).contains(&now.saturating_sub(self.written_at))
    }
}

/// The record on disk and what the start found in it. A struct rather than
/// bare statics so the tests drive their own in a temp dir.
struct ResumeStore {
    /// The folder the record is in. `None`: no data dir, nothing is recorded.
    dir: Option<OwnedDir>,
    /// The keys it is signed and verified with (MR-1933).
    keys: Keys,
    /// MR-1933: the one-shot marker that an unsigned 1.4.47 record has already
    /// been accepted for this account. It lives where a user cannot delete it
    /// to re-arm the one-time acceptance (the admin-only directory on Windows).
    /// `None` disables the one-time acceptance.
    legacy_marker: Option<PathBuf>,
    /// What the start found, until the UI takes it. Also what `record` and
    /// `discard` hold, so a discard cannot land between a record's check of
    /// `ended_by_choice` and its write.
    pending: Mutex<Option<Record>>,
    /// The last session ended for another reason than an update, and no new
    /// one is on record yet: nothing may be recorded.
    ended_by_choice: AtomicBool,
    /// MR-3026: this run follows an in-app update that did not go in.
    update_failed: AtomicBool,
    /// The same, until the UI has told the user.
    failure_untold: AtomicBool,
    /// This start was not the one after the update and left the record on disk
    /// for it. A session of this run takes the record's place.
    left: AtomicBool,
    /// MR-3661: at its start this run was refused the record on disk (root's,
    /// and this run is not root), and no session of its own is on record yet.
    /// Never on Windows, where every run has the same rights.
    unread: AtomicBool,
}

impl ResumeStore {
    fn new(dir: Option<OwnedDir>, keys: Keys, legacy_marker: Option<PathBuf>) -> Self {
        Self {
            dir,
            keys,
            legacy_marker,
            pending: Mutex::new(None),
            ended_by_choice: AtomicBool::new(false),
            update_failed: AtomicBool::new(false),
            failure_untold: AtomicBool::new(false),
            left: AtomicBool::new(false),
            unread: AtomicBool::new(false),
        }
    }

    fn pending(&self) -> std::sync::MutexGuard<'_, Option<Record>> {
        self.pending.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn record(&self, target: ResumeTarget, version: &str, now: i64) {
        let Some(dir) = &self.dir else { return };
        let _held = self.pending();
        if self.ended_by_choice.load(Ordering::SeqCst) {
            tracing::info!("The VPN session was ended by choice — not recording it for an update");
            return;
        }
        let record = Record {
            version: version.to_string(),
            written_at: now,
            target,
        };
        let Some(signed) = sign(record, &(self.keys)()) else {
            tracing::warn!(
                "No settings key to sign the VPN session record with — not recording it for the update"
            );
            return;
        };
        match write_record(dir, &signed) {
            Ok(()) => tracing::info!("Recorded the VPN session for the update to resume"),
            Err(e) => tracing::warn!("Could not record the VPN session for the update: {e}"),
        }
    }

    /// `failed_update`: the version an in-app update could not install, when the
    /// installer left that note (MR-3026). A note that names THIS version is
    /// ignored: the update went in after all, as far as the app goes.
    fn load(&self, failed_update: Option<&str>, version: &str, now: i64) {
        let update_failed = failed_update.is_some_and(|target| target != version);
        self.update_failed.store(update_failed, Ordering::SeqCst);
        self.failure_untold.store(update_failed, Ordering::SeqCst);
        if update_failed {
            tracing::warn!("The last in-app update was not installed (the installer's note)");
        }
        // Recent, but of this very version: the update may still be going in.
        let for_a_later_start =
            |record: &Record| record.fresh(now) && !record.resumable(version, now, update_failed);
        let found = self
            .dir
            .as_ref()
            .and_then(|dir| self.read_once(dir, for_a_later_start));
        // LOW 3 (#287 review): close the one-time unsigned-record window on the
        // FIRST start whether or not a 1.4.47 record was found (the genuine one
        // was already read just above). Otherwise the window would stay open
        // forever and an attacker could plant an unsigned record with a fresh
        // `written_at` at any later date and have it resumed.
        self.close_legacy_window();
        let mut pending = self.pending();
        *pending = None;
        match found {
            Some(record) if record.resumable(version, now, update_failed) => {
                tracing::info!("Started after an update that ended a VPN session — resuming it");
                *pending = Some(record);
            }
            Some(_) => tracing::info!(
                "Dropped a VPN session record that is not from an update, or is too old"
            ),
            None => {}
        }
    }

    /// Mark the unsigned-record window closed if it is not already (LOW 3).
    fn close_legacy_window(&self) {
        let Some(marker) = self.legacy_marker.as_ref() else {
            return;
        };
        if marker_present(marker) {
            return;
        }
        match create_marker(marker) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => tracing::warn!("Could not close the unsigned-record window ({e})"),
        }
    }

    fn take(&self, version: &str, now: i64) -> Option<ResumeTarget> {
        let record = self.pending().take()?;
        record
            .resumable(version, now, self.update_failed.load(Ordering::SeqCst))
            .then_some(record.target)
    }

    fn discard(&self) {
        self.end(false);
    }

    /// MR-3661: a quit. A record this run could not read stays where it is.
    fn discard_at_exit(&self) {
        self.end(self.unread.load(Ordering::SeqCst));
    }

    fn end(&self, leave_the_file: bool) {
        let mut pending = self.pending();
        self.ended_by_choice.store(true, Ordering::SeqCst);
        *pending = None;
        if leave_the_file {
            tracing::info!("Left the VPN session record of another user's run where it is");
            return;
        }
        if let Some(dir) = &self.dir {
            if dir.remove_file(FILE_NAME).is_ok() {
                tracing::info!(
                    "The VPN session ended for another reason than an update — not resuming it"
                );
            }
        }
    }

    fn session_started(&self) {
        self.ended_by_choice.store(false, Ordering::SeqCst);
        // The user has a session again, so the one the update ended is over.
        // Only a record this start left: never one that this run wrote.
        if self.left.swap(false, Ordering::SeqCst) {
            if let Some(dir) = &self.dir {
                let _ = crate::utils::in_place(|| dir.remove_file(FILE_NAME));
            }
        }
        // From here on a quit ends this run's own session.
        self.unread.store(false, Ordering::SeqCst);
    }
}

/// Write via a uniquely-named staging file and a rename, so a record is whole
/// or absent. Owner-only on multi-user Unix hosts, like the logs beside it.
///
/// MR-1945 H1: the staging file is created new through a checked handle and
/// renamed within `dir`, never written to a predictable path a user could have
/// turned into a symlink; `dir` is held open for the process lifetime.
fn write_record(dir: &OwnedDir, record: &SignedRecord) -> std::io::Result<()> {
    // R5: created inside verified, held parents and held from then on.
    dir.ensure_held()?;
    let bytes = serde_json::to_vec(record).map_err(std::io::Error::other)?;
    let staging = format!("{FILE_NAME}.{:016x}.tmp", rand::random::<u64>());
    let written = dir
        .create_new(&staging)
        .and_then(|mut f| {
            f.write_all(&bytes)?;
            f.sync_all()
        })
        .and_then(|()| dir.rename_within(&staging, FILE_NAME));
    if written.is_err() {
        let _ = dir.remove_file(&staging);
    }
    written
}

impl ResumeStore {
    /// Read the record and delete it. `None` when there is none, when it
    /// cannot be deleted (it would be used again), when it is larger than
    /// [`MAX_RECORD_BYTES`], when it is unreadable, or when it is neither
    /// signed with the settings key nor the one accepted unsigned record
    /// (MR-1933). `None` too for one the settings key signed that is
    /// `for_a_later_start`, and only that one stays on disk.
    fn read_once(
        &self,
        dir: &OwnedDir,
        for_a_later_start: impl Fn(&Record) -> bool,
    ) -> Option<Record> {
        let mut bytes = Vec::new();
        // At most one byte past the cap is read, and the handle is closed
        // before the delete. Both through checked handles (MR-1945): a
        // junction planted on the folder neither feeds this a file from
        // elsewhere nor has the delete remove one.
        let file = match dir.open_rw(FILE_NAME) {
            Ok(file) => file,
            Err(e) => {
                let refused = e.kind() == std::io::ErrorKind::PermissionDenied;
                self.unread.store(cfg!(unix) && refused, Ordering::SeqCst);
                return None;
            }
        };
        file.take(MAX_RECORD_BYTES + 1)
            .read_to_end(&mut bytes)
            .ok()?;
        let oversized = bytes.len() as u64 > MAX_RECORD_BYTES;
        let signed = if oversized {
            None
        } else {
            serde_json::from_slice::<SignedRecord>(&bytes).ok()
        };
        let ours = signed
            .as_ref()
            .filter(|signed| verifies(signed, &(self.keys)()))
            .map(|signed| &signed.record);
        if ours.is_some_and(for_a_later_start) {
            self.left.store(true, Ordering::SeqCst);
            tracing::info!("Left this version's VPN session record for the start after the update");
            return None;
        }
        dir.remove_file(FILE_NAME).ok()?;
        if oversized {
            return None;
        }
        if let Some(record) = ours {
            return Some(record.clone());
        }
        if signed.is_some() {
            tracing::warn!("Dropped a VPN session record that is not signed with the settings key");
            return None;
        }
        // MR-1933: 1.4.47 wrote this record UNSIGNED. Accept it exactly once,
        // only if it names that version, so the update FROM 1.4.47 can resume —
        // every later version signs. The one-shot marker (in a place a user
        // cannot clear) closes the window after the first boot of the new
        // version, so a planted unsigned record cannot drive a connect twice.
        self.accept_unsigned_once(&bytes)
    }

    fn accept_unsigned_once(&self, bytes: &[u8]) -> Option<Record> {
        let marker = self.legacy_marker.as_ref()?;
        let record: Record = serde_json::from_slice(bytes).ok()?;
        if record.version != LEGACY_UNSIGNED_VERSION {
            return None;
        }
        if marker_present(marker) {
            tracing::warn!("An unsigned VPN session record was ignored (already accepted once)");
            return None;
        }
        // Close the window first, whatever happens next: this one-time
        // acceptance must not be re-armable even if the record is then too old
        // to resume.
        if let Err(e) = create_marker(marker) {
            // Could not record the one-shot (or one appeared meanwhile):
            // refuse rather than risk accepting it again on the next boot.
            tracing::warn!("Could not mark the 1.4.47 resume record consumed ({e}); ignoring it");
            return None;
        }
        tracing::info!("Accepted the unsigned 1.4.47 VPN session record once");
        Some(record)
    }
}

/// The one build that wrote the resume record unsigned (MR-1933).
const LEGACY_UNSIGNED_VERSION: &str = "1.4.47";

/// `<data_dir>/BirdoVPN`, where the record lives.
fn default_dir() -> Option<OwnedDir> {
    dirs::data_dir().map(|base| OwnedDir::new(base, &["BirdoVPN"]))
}

/// The one-shot marker for the 1.4.47 unsigned-record acceptance (MR-1933),
/// where a user cannot delete it: the admin-only directory on Windows (per
/// account), root's own state directory elsewhere.
///
/// MR-2089 (review of #327): that is `root_state::STATE_DIR` now. It was
/// `<data_dir>/BirdoVPN`, the USER's own folder whenever the launch kept HOME,
/// where they could delete it to re-open the window, and where root created
/// it by path through any link planted at its name ([`create_marker`]).
fn default_legacy_marker() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        let dir = crate::utils::protected_dir::ensure().ok()?;
        let sid = crate::utils::protected_dir::current_user_sid().ok()?;
        windows_legacy_marker(
            &dir,
            &sid,
            crate::utils::protected_dir::legacy_upgrade_window(),
        )
    }
    #[cfg(not(windows))]
    {
        Some(
            std::path::Path::new(crate::utils::root_state::STATE_DIR)
                .join("resume-unsigned-consumed"),
        )
    }
}

/// Off Windows, where 1.4.48 kept the one-shot marker: `<data_dir>/BirdoVPN`.
/// Looked at only by [`carry_closed_window`], never opened or followed.
#[cfg(not(windows))]
fn marker_of_1_4_48() -> Option<PathBuf> {
    dirs::data_dir().map(|base| base.join("BirdoVPN").join("resume-unsigned-consumed"))
}

/// Keep the window 1.4.48 closed closed now that the marker lives in the
/// state directory: anything at `old` (that build's marker) has `marker` made
/// first, before the first start of this build can accept a planted unsigned
/// record there. It can only ever close the window: whoever can write `old`
/// can only stop a record from being accepted.
#[cfg(not(windows))]
fn carry_closed_window(old: Option<&std::path::Path>, marker: &std::path::Path) {
    if !old.is_some_and(marker_present) || marker_present(marker) {
        return;
    }
    match create_marker(marker) {
        Ok(()) => {
            tracing::info!("The unsigned-record window an earlier version closed stays closed")
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        // `accept_unsigned_once` refuses all the same when it cannot make the
        // marker either.
        Err(e) => tracing::warn!("Could not carry the closed unsigned-record window over ({e})"),
    }
}

/// Whether the one-shot marker is there. Anything at its name counts, a link
/// too: it is never followed (a dangling link answered `exists()` false).
fn marker_present(marker: &std::path::Path) -> bool {
    fs::symlink_metadata(marker).is_ok()
}

/// Create the one-shot marker: a new empty file, never through a link at its
/// name. `AlreadyExists` when anything is there already.
///
/// MR-2089 (review of #327): it was `fs::write` by path (O_CREAT|O_TRUNC,
/// following a link) after an `exists()` check that a dangling link passes,
/// so root created or emptied whatever file a link at the name pointed to:
/// `/etc/nologin`, say, which locks every other user out. Off Windows it is
/// now O_CREAT|O_EXCL|O_NOFOLLOW, owner-only, in a folder that must be ours
/// alone (`root_state::ensure_private_dir`, never `create_dir_all`).
fn create_marker(marker: &std::path::Path) -> std::io::Result<()> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        if let Some(parent) = marker.parent() {
            crate::utils::root_state::ensure_private_dir(parent)?;
        }
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(not(unix))]
    {
        if let Some(parent) = marker.parent() {
            fs::create_dir_all(parent)?;
        }
    }
    opts.open(marker).map(drop)
}

/// R1 (Windows): the unsigned 1.4.47 record can only be the update FROM
/// 1.4.47, so its one-time acceptance exists only on the first start after the
/// installer upgraded a pre-MR-1721 install (`upgrade_window`). On a fresh
/// install there is no marker, so `accept_unsigned_once` accepts nothing: an
/// unsigned record planted there with a fresh `written_at` connects nobody.
#[cfg_attr(not(windows), allow(dead_code))]
fn windows_legacy_marker(
    admin_only: &std::path::Path,
    sid: &str,
    upgrade_window: bool,
) -> Option<PathBuf> {
    upgrade_window.then(|| admin_only.join(format!("resume-unsigned-consumed-{sid}")))
}

static STORE: LazyLock<ResumeStore> = LazyLock::new(|| {
    let marker = default_legacy_marker();
    #[cfg(not(windows))]
    if let Some(marker) = &marker {
        carry_closed_window(marker_of_1_4_48().as_deref(), marker);
    }
    ResumeStore::new(
        default_dir(),
        Box::new(crate::commands::settings::existing_signing_keys),
        marker,
    )
});

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

/// The in-app updater, before it ends the session to install or to restart.
pub(crate) fn record(target: &ConnectTarget) {
    STORE.record(ResumeTarget::of(target), VERSION, now());
}

/// What an exit leaves to resume: the session on record, unless the exit ran
/// the teardown (the user quit) or Windows is ending the user's session.
fn kept_at_exit(
    teardown_started: bool,
    os_session_ending: bool,
    on_record: Option<ConnectTarget>,
) -> Option<ResumeTarget> {
    if teardown_started || os_session_ending {
        return None;
    }
    on_record.as_ref().map(ResumeTarget::of)
}

/// `main.rs`, at `RunEvent::Exit`. `teardown_started`: the exit came through
/// `ExitRequested` and its teardown, which ends (and discards) the session.
/// Synchronous and brief: tao exits the process as soon as this returns.
pub fn record_if_exit_kept_the_session(app: &AppHandle, teardown_started: bool) {
    // Windows only. On macOS a plain Quit — Cmd+Q, the Dock's Quit (Tauri's
    // default menu Quit is `terminate:`), logout — also reaches
    // `RunEvent::Exit` with no `ExitRequested` (tao's applicationWillTerminate),
    // and must never leave a session to resume. The in-app update records its
    // own before it ends the session (`install_update`).
    if !cfg!(target_os = "windows") {
        return;
    }
    let on_record = app
        .try_state::<AutoReconnectService>()
        .and_then(|ar| ar.current_info_now())
        .map(|info| ConnectTarget::of(&info));
    if let Some(target) = kept_at_exit(teardown_started, os_session_ending(), on_record) {
        STORE.record(target, VERSION, now());
    }
}

/// Windows is shutting down or signing the user out: a WM_ENDSESSION then
/// comes from that, not from an installer.
fn os_session_ending() -> bool {
    #[cfg(target_os = "windows")]
    {
        use windows::Win32::UI::WindowsAndMessaging::{GetSystemMetrics, SM_SHUTTINGDOWN};
        // SAFETY: GetSystemMetrics takes an index and reads system state; it
        // has no pointer arguments and no preconditions.
        unsafe { GetSystemMetrics(SM_SHUTTINGDOWN) != 0 }
    }
    #[cfg(not(target_os = "windows"))]
    {
        false
    }
}

/// MR-3065: an in-app update could not remove an older version, and the user
/// has not been told yet.
static OLD_VERSION_UNTOLD: AtomicBool = AtomicBool::new(false);

/// `main.rs`, in `setup()`: read (and delete) the record, keep it for the UI if
/// it is from an update. One of this version's own may be left on disk for the
/// start after the update (module docs). Here too, for the same reason — past
/// the single-instance check, once per run — the installer's note of a failed
/// update is taken (MR-3026).
pub fn load_at_start() {
    #[cfg(windows)]
    let failed_update = crate::utils::protected_dir::take_failed_update();
    #[cfg(not(windows))]
    let failed_update: Option<String> = None;
    STORE.load(failed_update.as_deref(), VERSION, now());
    // MR-3065: the installer's request to say that an old version is still
    // installed, taken here for the same reason.
    #[cfg(windows)]
    OLD_VERSION_UNTOLD.store(
        crate::utils::protected_dir::take_old_version_notice(),
        Ordering::SeqCst,
    );
}

/// Every end of a session but an update's (`session::end_session`), an
/// install that failed, and a sign-in typed in by hand (`auth`, `oauth`).
/// Nothing is recorded again until [`session_started`].
pub fn discard() {
    crate::utils::in_place(|| STORE.discard());
}

/// The end of a session by quitting the app (`session::end_session`): as
/// [`discard`], but a record this run could not read stays (MR-3661).
pub fn discard_at_exit() {
    crate::utils::in_place(|| STORE.discard_at_exit());
}

/// A new session is on record (`AutoReconnectService::store_last_config`):
/// an update may record it again, and the record this start left on disk for
/// a later one goes.
pub fn session_started() {
    STORE.session_started();
}

/// What [`take_update_resume`] sends. `parseUpdateResume` in `src/lib/ipc.ts`
/// reads this shape.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateResume {
    #[serde(flatten)]
    target: ResumeTarget,
    /// MR-3026: the update did not go in; this is the old version.
    update_failed: bool,
}

/// MR-3026: whether the last in-app update did not go in and the user has not
/// been told yet. True once per run at most.
#[tauri::command]
pub fn take_failed_update() -> bool {
    STORE.failure_untold.swap(false, Ordering::SeqCst)
}

/// MR-3065: whether the installer could not remove an older version of the
/// app and the user has not been told yet (`OldVersionLeftDialog`). True once
/// per run at most.
#[tauri::command]
pub fn take_old_version_left() -> bool {
    OLD_VERSION_UNTOLD.swap(false, Ordering::SeqCst)
}

/// The session the update ended, once: on the first start of the new version,
/// or of the old one after a failed update (MR-3026), within [`MAX_AGE_SECS`]
/// of the update. The session controller asks once the
/// settings and the server list are in (signed in, consent given), unless the
/// user has connected or disconnected first.
#[tauri::command]
pub fn take_update_resume() -> Option<UpdateResume> {
    STORE.take(VERSION, now()).map(|target| UpdateResume {
        target,
        update_failed: STORE.update_failed.load(Ordering::SeqCst),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: i64 = 1_791_000_000;

    fn single(id: &str) -> ResumeTarget {
        ResumeTarget::SingleHop {
            server_id: id.into(),
        }
    }

    /// The settings key, in these tests.
    /// A key minted per test run, as the app mints the real one.
    static KEY: LazyLock<[u8; 32]> = LazyLock::new(rand::random);
    /// Some other key.
    static OTHER: LazyLock<[u8; 32]> = LazyLock::new(rand::random);

    fn keyed(key: [u8; 32]) -> Keys {
        Box::new(move || vec![key.to_vec()])
    }

    fn store(dir: &tempfile::TempDir) -> ResumeStore {
        ResumeStore::new(
            Some(OwnedDir::new(dir.path(), &[])),
            keyed(*KEY),
            Some(dir.path().join("marker").join("consumed")),
        )
    }

    fn signed_bytes(record: Record, key: [u8; 32]) -> Vec<u8> {
        serde_json::to_vec(&sign(record, &[key.to_vec()]).unwrap()).unwrap()
    }

    fn record_of(target: ResumeTarget) -> Record {
        record_ver(target, "1.4.47")
    }

    fn record_ver(target: ResumeTarget, version: &str) -> Record {
        Record {
            version: version.into(),
            written_at: T,
            target,
        }
    }

    fn unsigned_bytes(record: &Record) -> Vec<u8> {
        serde_json::to_vec(record).unwrap()
    }

    /// MR-1861: connected when the update began, so the first start of the
    /// new version puts the session back — once.
    #[test]
    fn the_first_start_after_an_update_resumes_the_session_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE_NAME);
        store(&dir).record(single("node-7"), "1.4.47", T);
        assert!(path.exists());

        let next = store(&dir);
        next.load(None, "1.4.48", T + 90);
        assert!(!path.exists(), "the record is deleted when it is read");
        assert_eq!(next.take("1.4.48", T + 95), Some(single("node-7")));
        assert_eq!(next.take("1.4.48", T + 96), None, "taken once");

        // A second start finds nothing.
        let again = store(&dir);
        again.load(None, "1.4.48", T + 120);
        assert_eq!(again.take("1.4.48", T + 121), None);
    }

    /// The same version starting again is no update: a crash, a shutdown, a
    /// reinstall of the same build. It uses nothing. But the user may also have
    /// opened it while the installer still waited, so the record stays for the
    /// start after the update, which resumes the session once.
    #[test]
    fn a_start_before_the_update_leaves_the_record_for_the_one_after_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE_NAME);
        store(&dir).record(single("node-7"), "1.4.47", T);
        for early in [T + 10, T + 20] {
            let next = store(&dir);
            next.load(None, "1.4.47", early);
            assert!(path.exists(), "deleted by a start before the update");
            assert_eq!(next.take("1.4.47", early + 1), None, "no update yet");
        }

        let updated = store(&dir);
        updated.load(None, "1.4.48", T + 60);
        assert!(!path.exists());
        assert_eq!(updated.take("1.4.48", T + 61), Some(single("node-7")));
        assert_eq!(updated.take("1.4.48", T + 62), None, "taken once");
    }

    /// The same for an update that did not go in in the end: the start that has
    /// the installer's note (MR-3026) still finds the session.
    #[test]
    fn a_start_before_a_failed_update_leaves_the_record_for_the_one_with_the_note() {
        let dir = tempfile::tempdir().unwrap();
        store(&dir).record(single("node-7"), "1.4.57", T);
        store(&dir).load(None, "1.4.57", T + 10);

        let after = store(&dir);
        after.load(Some("1.4.58"), "1.4.57", T + 40);
        assert!(!dir.path().join(FILE_NAME).exists());
        assert_eq!(after.take("1.4.57", T + 41), Some(single("node-7")));
        assert!(after.failure_untold.load(Ordering::SeqCst));
    }

    /// A record that was left does not stay for ever. The first start after the
    /// hour deletes it, whatever its version, and so do a start whose clock
    /// moved back, a new session of the run that left it, and every end of a
    /// session but an update's.
    #[test]
    fn a_record_that_was_left_does_not_stay_for_ever() {
        let is_there = |dir: &tempfile::TempDir| dir.path().join(FILE_NAME).exists();
        let left = || {
            let dir = tempfile::tempdir().unwrap();
            store(&dir).record(single("node-7"), "1.4.47", T);
            let early = store(&dir);
            early.load(None, "1.4.47", T + 10);
            assert!(is_there(&dir), "deleted by a start before the update");
            (dir, early)
        };

        let (dir, _) = left();
        store(&dir).load(None, "1.4.47", T + MAX_AGE_SECS);
        assert!(is_there(&dir), "the hour is not over");
        store(&dir).load(None, "1.4.47", T + MAX_AGE_SECS + 1);
        assert!(!is_there(&dir), "still there after the hour");

        let (dir, _) = left();
        store(&dir).load(None, "1.4.47", T - 1);
        assert!(!is_there(&dir), "written in the future");

        let (dir, early) = left();
        early.session_started();
        assert!(!is_there(&dir), "outlived a new session");

        let (dir, early) = left();
        early.discard();
        assert!(!is_there(&dir), "outlived a Quit");
    }

    /// The session of the run that left a record takes its place, and a later
    /// session of that run does not delete what the run recorded itself.
    #[test]
    fn a_session_of_the_run_that_left_a_record_takes_its_place() {
        let dir = tempfile::tempdir().unwrap();
        store(&dir).record(single("node-7"), "1.4.47", T);
        let early = store(&dir);
        early.load(None, "1.4.47", T + 10);
        early.session_started();
        early.record(single("node-8"), "1.4.47", T + 20);
        early.session_started();

        let updated = store(&dir);
        updated.load(None, "1.4.48", T + 60);
        assert_eq!(updated.take("1.4.48", T + 61), Some(single("node-8")));
    }

    /// Only a record the settings key signed is left: a start of the same
    /// version deletes every other one, as any start does.
    #[test]
    fn a_start_before_the_update_leaves_only_a_signed_record() {
        let own = || record_ver(single("node-7"), "1.4.57");
        let mut oversized = signed_bytes(own(), *KEY);
        oversized.resize(MAX_RECORD_BYTES as usize + 1, b' ');
        for (what, bytes) in [
            ("unsigned", unsigned_bytes(&own())),
            ("another key", signed_bytes(own(), *OTHER)),
            ("oversized", oversized),
            ("unreadable", b"{\"record\":".to_vec()),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join(FILE_NAME);
            fs::write(&path, &bytes).unwrap();
            let s = store(&dir);
            s.load(None, "1.4.57", T + 5);
            assert!(!path.exists(), "{what}: left on disk");
            assert_eq!(s.take("1.4.57", T + 6), None, "{what}: resumed");
        }
    }

    /// MR-3026: an in-app update that did not go in started the old version
    /// again. The installer's note says so, and the session comes back, once.
    #[test]
    fn a_start_of_the_same_version_after_a_failed_update_resumes_once() {
        let dir = tempfile::tempdir().unwrap();
        store(&dir).record(single("node-7"), "1.4.57", T);
        let next = store(&dir);
        next.load(Some("1.4.58"), "1.4.57", T + 40);
        assert!(!dir.path().join(FILE_NAME).exists());
        assert!(next.failure_untold.load(Ordering::SeqCst));
        assert_eq!(next.take("1.4.57", T + 41), Some(single("node-7")));
        assert_eq!(next.take("1.4.57", T + 42), None, "taken once");

        // The note is gone by then: the next start of this version is a crash's
        // or a shutdown's, and uses nothing.
        store(&dir).record(single("node-7"), "1.4.57", T + 100);
        let after = store(&dir);
        after.load(None, "1.4.57", T + 110);
        assert_eq!(after.take("1.4.57", T + 111), None);
        assert!(!after.failure_untold.load(Ordering::SeqCst));
    }

    /// MR-3026: the note opens nothing else. A user who had disconnected before
    /// the update has no record and stays disconnected (but is told), and the
    /// age limit and the signature hold as ever.
    #[test]
    fn a_failed_update_lifts_only_the_version_check() {
        let dir = tempfile::tempdir().unwrap();
        let none = store(&dir);
        none.load(Some("1.4.58"), "1.4.57", T);
        assert_eq!(none.take("1.4.57", T + 1), None);
        assert!(none.failure_untold.load(Ordering::SeqCst));

        store(&dir).record(single("node-7"), "1.4.57", T);
        let late = store(&dir);
        late.load(Some("1.4.58"), "1.4.57", T + MAX_AGE_SECS + 1);
        assert_eq!(late.take("1.4.57", T + MAX_AGE_SECS + 2), None);

        store(&dir).record(single("node-7"), "1.4.57", T);
        let slow = store(&dir);
        slow.load(Some("1.4.58"), "1.4.57", T + 5);
        assert_eq!(slow.take("1.4.57", T + MAX_AGE_SECS + 1), None);

        let planted = signed_bytes(record_ver(single("node-7"), "1.4.57"), *OTHER);
        fs::write(dir.path().join(FILE_NAME), planted).unwrap();
        let unsigned = store(&dir);
        unsigned.load(Some("1.4.58"), "1.4.57", T + 5);
        assert_eq!(unsigned.take("1.4.57", T + 6), None);
    }

    /// MR-3026: the installer stopped after it had replaced the exe, so the
    /// version it names is the one running: an update like any other, and no
    /// word of a failure.
    #[test]
    fn a_note_that_names_this_version_is_no_failure() {
        let dir = tempfile::tempdir().unwrap();
        store(&dir).record(single("node-7"), "1.4.57", T);
        let next = store(&dir);
        next.load(Some("1.4.58"), "1.4.58", T + 40);
        assert!(!next.failure_untold.load(Ordering::SeqCst));
        assert_eq!(next.take("1.4.58", T + 41), Some(single("node-7")));
    }

    /// MR-3065: the installer's request is told once, then never again.
    #[test]
    fn an_old_version_left_is_told_once() {
        assert!(!take_old_version_left());
        OLD_VERSION_UNTOLD.store(true, Ordering::SeqCst);
        assert!(take_old_version_left());
        assert!(!take_old_version_left());
    }

    /// MR-3026 on the machine's real registry, with real starts: the installer
    /// leaves its note, the next start of the app reads it, deletes it, says that
    /// the update was not installed and puts the session back, and the start after
    /// that finds nothing. The installer's half is in
    /// `scripts/ci/nsis-msi-era-upgrade.ps1`, the window's in
    /// `SessionController.test.tsx`.
    #[cfg(windows)]
    mod the_installers_note {
        use super::*;
        use crate::utils::protected_dir;
        use serde_json::json;
        use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, KEY_SET_VALUE, KEY_WOW64_64KEY};

        const CHILD: &str = "BIRDO_FAILED_UPDATE_CHILD";

        /// The app as a process of its own: what a start has found lives as long
        /// as its process.
        #[test]
        #[ignore = "a child process of the test below"]
        fn a_run_of_the_app() {
            match std::env::var(CHILD).as_deref() {
                // Connected, and the user installs an update.
                Ok("update") => record(&ConnectTarget::SingleHop {
                    server_id: "node-7".into(),
                    origin: Default::default(),
                }),
                // What the window asks after a start, each twice.
                Ok("start") => {
                    load_at_start();
                    let said = (
                        take_failed_update(),
                        take_failed_update(),
                        take_update_resume(),
                        take_update_resume(),
                    );
                    println!("said: {}", serde_json::to_string(&said).unwrap());
                }
                other => panic!("started by the test below, not with {other:?}"),
            }
        }

        fn run(role: &str) -> String {
            let out = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--ignored", "--exact", "--nocapture"])
                .arg("commands::update_resume::tests::the_installers_note::a_run_of_the_app")
                .env(CHILD, role)
                .output()
                .unwrap();
            let said = String::from_utf8_lossy(&out.stdout).into_owned();
            // A name that no test has ends well too.
            let ran = out.status.success() && said.contains("1 passed");
            let errors = String::from_utf8_lossy(&out.stderr);
            assert!(ran, "{role}: {said}{errors}");
            said
        }

        fn start() -> serde_json::Value {
            let out = run("start");
            let (_, said) = out.split_once("said: ").expect("an answer");
            serde_json::from_str(said.lines().next().unwrap()).unwrap()
        }

        #[test]
        fn the_next_start_reads_it_once() {
            // The note, the record and the key are the machine's own, and a
            // developer's machine may have BirdoVPN. GitHub's is thrown away.
            if std::env::var_os("GITHUB_ACTIONS").is_none() {
                eprintln!("SKIPPED: it writes where BirdoVPN does, so only on GitHub's machine");
                return;
            }
            // The key that signs the record: there once the app has saved a setting.
            let sid = protected_dir::current_user_sid().unwrap();
            let key_file = format!("settings-hmac-{sid}.key");
            let key_file = protected_dir::ensure().unwrap().join(key_file);
            fs::write(&key_file, hex::encode(*KEY)).unwrap();
            // As the installer writes it: a string, in the 64-bit view.
            let access = KEY_QUERY_VALUE | KEY_SET_VALUE | KEY_WOW64_64KEY;
            let (state, _) = winreg::RegKey::predef(HKEY_LOCAL_MACHINE)
                .create_subkey_with_flags(r"SOFTWARE\BirdoVPN", access)
                .unwrap();
            let note = || state.get_value::<String, _>("UpdateFailed").ok();
            let the_installer_fails = || {
                state.set_value("UpdateFailed", &"999.0.0").unwrap();
                assert_eq!(note().as_deref(), Some("999.0.0"));
            };
            let session =
                json!({ "kind": "singleHop", "serverId": "node-7", "updateFailed": true });
            let back = json!([true, false, session, null]);
            let told = json!([true, false, null, null]);
            let nothing = json!([false, false, null, null]);

            // Connected when the update began: told once, and the session comes back.
            run("update");
            the_installer_fails();
            assert_eq!(start(), back);
            assert_eq!(note(), None, "the note is still there");
            assert_eq!(start(), nothing, "the second start");

            // Disconnected when it began: told, and nothing connects.
            the_installer_fails();
            assert_eq!(start(), told);
            assert_eq!(note(), None, "the note is still there");

            // Somebody opened the app while the installer still waited, so there is
            // no note yet: nothing comes back, and the record stays for the start
            // that has the note. That one uses it up.
            run("update");
            assert_eq!(start(), nothing, "no note yet");
            the_installer_fails();
            assert_eq!(start(), back, "the start with the note");
            assert_eq!(start(), nothing, "the start after it");

            fs::remove_file(&key_file).unwrap();
        }
    }

    /// MR-3026: the shape `parseUpdateResume` reads.
    #[test]
    fn the_wire_shape_says_whether_the_update_failed() {
        let wire = |target, update_failed| {
            serde_json::to_value(UpdateResume {
                target,
                update_failed,
            })
            .unwrap()
        };
        assert_eq!(
            wire(single("node-7"), true),
            serde_json::json!({ "kind": "singleHop", "serverId": "node-7", "updateFailed": true })
        );
        assert_eq!(
            wire(
                ResumeTarget::MultiHop {
                    entry_id: "a".into(),
                    exit_id: "b".into()
                },
                false
            ),
            serde_json::json!({
                "kind": "multiHop", "entryId": "a", "exitId": "b", "updateFailed": false
            })
        );
    }

    /// A stale record never connects anyone: older than an hour at start, or
    /// by the time the UI asks, or written "in the future".
    #[test]
    fn a_record_older_than_an_hour_is_dropped() {
        let dir = tempfile::tempdir().unwrap();
        store(&dir).record(single("node-7"), "1.4.47", T);
        let late = store(&dir);
        late.load(None, "1.4.48", T + MAX_AGE_SECS + 1);
        assert!(!dir.path().join(FILE_NAME).exists());
        assert_eq!(late.take("1.4.48", T + MAX_AGE_SECS + 2), None);

        store(&dir).record(single("node-7"), "1.4.47", T);
        let slow = store(&dir);
        slow.load(None, "1.4.48", T + MAX_AGE_SECS - 5);
        assert_eq!(slow.take("1.4.48", T + MAX_AGE_SECS + 1), None);

        store(&dir).record(single("node-7"), "1.4.47", T + 600);
        let skewed = store(&dir);
        skewed.load(None, "1.4.48", T);
        assert_eq!(skewed.take("1.4.48", T + 1), None);

        // At the limit it still counts.
        store(&dir).record(single("node-7"), "1.4.47", T);
        let edge = store(&dir);
        edge.load(None, "1.4.48", T + MAX_AGE_SECS);
        assert_eq!(
            edge.take("1.4.48", T + MAX_AGE_SECS),
            Some(single("node-7"))
        );
    }

    /// Disconnect, Quit, sign-out and a failed install discard the record and
    /// anything the start already found.
    #[test]
    fn discard_forgets_the_record_and_the_pending_resume() {
        let dir = tempfile::tempdir().unwrap();
        let s = store(&dir);
        s.record(single("node-7"), "1.4.47", T);
        s.discard();
        assert!(!dir.path().join(FILE_NAME).exists());
        let next = store(&dir);
        next.load(None, "1.4.48", T + 5);
        assert_eq!(next.take("1.4.48", T + 6), None);

        store(&dir).record(single("node-7"), "1.4.47", T);
        let found = store(&dir);
        found.load(None, "1.4.48", T + 5);
        found.discard();
        assert_eq!(found.take("1.4.48", T + 6), None);

        // A quit too: this run's own session, or a record it has read.
        let quits = store(&dir);
        quits.record(single("node-7"), "1.4.47", T);
        quits.discard_at_exit();
        assert!(!dir.path().join(FILE_NAME).exists());
        quits.record(single("node-7"), "1.4.47", T);
        assert!(
            !dir.path().join(FILE_NAME).exists(),
            "recorded after a quit"
        );
    }

    /// A run that is refused the record on disk, as one without root is
    /// refused root's: mode 0 keeps the file's own user out as well (not
    /// root, which these tests do not run as).
    #[cfg(unix)]
    fn refused_the_record(dir: &tempfile::TempDir) -> ResumeStore {
        store(dir).record(single("node-7"), "1.4.58", T);
        open_to(dir, 0);
        let run = store(dir);
        run.load(None, "1.4.59", T + 30);
        assert_eq!(run.take("1.4.59", T + 31), None);
        assert!(dir.path().join(FILE_NAME).exists());
        run
    }

    #[cfg(unix)]
    fn open_to(dir: &tempfile::TempDir, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::Permissions::from_mode(mode);
        fs::set_permissions(dir.path().join(FILE_NAME), mode).unwrap();
    }

    /// MR-3661: the app updated itself as root, and the restart runs as the
    /// user. Quitting that run, to start BirdoVPN as root again, leaves root's
    /// record for the start that can read it.
    #[cfg(unix)]
    #[test]
    fn a_quit_leaves_a_record_this_run_could_not_read() {
        let dir = tempfile::tempdir().unwrap();
        refused_the_record(&dir).discard_at_exit();
        assert!(dir.path().join(FILE_NAME).exists());

        open_to(&dir, 0o600);
        let root = store(&dir);
        root.load(None, "1.4.59", T + 120);
        assert_eq!(root.take("1.4.59", T + 121), Some(single("node-7")));
        assert!(!dir.path().join(FILE_NAME).exists(), "used once");
    }

    /// MR-3661: every other end of a session (a sign-out, a sign-in typed in
    /// by hand) ends that record too, and so does a quit once this run has had
    /// a session of its own.
    #[cfg(unix)]
    #[test]
    fn only_a_quit_without_a_session_leaves_it() {
        let dir = tempfile::tempdir().unwrap();
        refused_the_record(&dir).discard();
        assert!(!dir.path().join(FILE_NAME).exists());

        let run = refused_the_record(&dir);
        run.session_started();
        run.discard_at_exit();
        assert!(!dir.path().join(FILE_NAME).exists());
    }

    /// Review of #276, L1: Disconnect discards first and clears the session on
    /// record later, after the teardown's lock. A WM_ENDSESSION (or an update)
    /// in between must not write back the session the user just ended; only
    /// a new session on record lifts that.
    #[test]
    fn nothing_is_recorded_after_a_discard_until_a_new_session_starts() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE_NAME);
        let s = store(&dir);
        s.discard();
        s.record(single("node-7"), "1.4.47", T);
        assert!(!path.exists(), "recorded a session the user had ended");

        s.session_started();
        s.record(single("node-8"), "1.4.47", T + 60);
        assert!(path.exists());
        let next = store(&dir);
        next.load(None, "1.4.48", T + 90);
        assert_eq!(next.take("1.4.48", T + 91), Some(single("node-8")));
    }

    /// Review of #276, L5: a record is a few hundred bytes. A larger file is
    /// deleted, never parsed.
    #[test]
    fn an_oversized_record_is_deleted_unread() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE_NAME);
        let valid = signed_bytes(record_of(single("node-7")), *KEY);
        // A valid record padded past the cap with JSON whitespace.
        let mut padded = valid.clone();
        padded.resize(MAX_RECORD_BYTES as usize + 1, b' ');
        fs::write(&path, &padded).unwrap();
        let s = store(&dir);
        s.load(None, "1.4.48", T + 5);
        assert!(!path.exists());
        assert_eq!(s.take("1.4.48", T + 6), None);

        // At the cap it is still read.
        padded.truncate(MAX_RECORD_BYTES as usize);
        fs::write(&path, &padded).unwrap();
        let s = store(&dir);
        s.load(None, "1.4.48", T + 5);
        assert_eq!(s.take("1.4.48", T + 6), Some(single("node-7")));
    }

    /// An unreadable record is deleted and ignored, never retried.
    #[test]
    fn an_unreadable_record_is_deleted_and_ignored() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE_NAME);
        fs::write(&path, b"{\"version\":").unwrap();
        let s = store(&dir);
        s.load(None, "1.4.48", T);
        assert!(!path.exists());
        assert_eq!(s.take("1.4.48", T), None);
    }

    /// A newer record replaces the older, and leaves no staging file.
    #[test]
    fn a_new_record_replaces_the_old_one_whole() {
        let dir = tempfile::tempdir().unwrap();
        store(&dir).record(single("node-1"), "1.4.47", T);
        let multi = ResumeTarget::MultiHop {
            entry_id: "entry-1".into(),
            exit_id: "exit-2".into(),
        };
        store(&dir).record(multi.clone(), "1.4.47", T + 30);
        let names: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(names, vec![FILE_NAME.to_string()]);
        let next = store(&dir);
        next.load(None, "1.4.48", T + 40);
        assert_eq!(next.take("1.4.48", T + 41), Some(multi));
    }

    // ── MR-1933: signed with the settings key ─────────────────────────────

    /// THE FINDING. The record makes the elevated app connect with no click,
    /// and it sits in a folder any process of the user can write. One that
    /// is not signed with the settings key — an unsigned record of any version
    /// but 1.4.47, a forgery, another key's — is deleted and never resumed. On
    /// main each of these connected. (The one-time 1.4.47 exception is its own
    /// test.)
    #[test]
    fn a_record_not_signed_with_the_settings_key_is_dropped() {
        let unsigned = unsigned_bytes(&record_ver(single("node-7"), "1.4.46"));
        let other_key = signed_bytes(record_of(single("node-7")), *OTHER);
        let mut tampered: serde_json::Value =
            serde_json::from_slice(&signed_bytes(record_of(single("node-7")), *KEY)).unwrap();
        tampered["record"]["target"]["serverId"] = "attacker-node".into();
        let tampered = serde_json::to_vec(&tampered).unwrap();
        let mut garbled: serde_json::Value =
            serde_json::from_slice(&signed_bytes(record_of(single("node-7")), *KEY)).unwrap();
        garbled["hmac"] = "zz".into();
        let garbled = serde_json::to_vec(&garbled).unwrap();

        for (what, bytes) in [
            ("unsigned (not 1.4.47)", unsigned),
            ("another key", other_key),
            ("a tampered target", tampered),
            ("a garbled MAC", garbled),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join(FILE_NAME);
            fs::write(&path, &bytes).unwrap();
            let s = store(&dir);
            s.load(None, "1.4.48", T + 5);
            assert!(!path.exists(), "{what}: not deleted");
            assert_eq!(s.take("1.4.48", T + 6), None, "{what}: resumed");
        }
    }

    /// MR-1933: 1.4.47 wrote the record unsigned, so the update FROM it must
    /// still resume. The unsigned record is accepted EXACTLY ONCE: a one-shot
    /// marker (which a user cannot reach) closes the window, so a second
    /// unsigned record — a plant — is dropped.
    #[test]
    fn an_unsigned_1447_record_is_accepted_exactly_once() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("marker").join("consumed");
        let s = ResumeStore::new(
            Some(OwnedDir::new(dir.path(), &[])),
            keyed(*KEY),
            Some(marker.clone()),
        );
        fs::write(
            dir.path().join(FILE_NAME),
            unsigned_bytes(&record_of(single("node-7"))),
        )
        .unwrap();

        s.load(None, "1.4.48", T + 5);
        assert_eq!(
            s.take("1.4.48", T + 6),
            Some(single("node-7")),
            "the upgrade resumes"
        );
        assert!(marker.exists(), "the one-shot window is closed");

        // A second unsigned 1.4.47 record (a plant) is ignored now.
        fs::write(
            dir.path().join(FILE_NAME),
            unsigned_bytes(&record_of(single("attacker-node"))),
        )
        .unwrap();
        let s2 = ResumeStore::new(
            Some(OwnedDir::new(dir.path(), &[])),
            keyed(*KEY),
            Some(marker),
        );
        s2.load(None, "1.4.48", T + 5);
        assert_eq!(
            s2.take("1.4.48", T + 6),
            None,
            "a second unsigned record is a plant"
        );
    }

    /// The one-time acceptance still obeys the version and age checks, and
    /// closes its window even when it does not resume (so it cannot be re-armed
    /// by an aged record).
    #[test]
    fn the_unsigned_acceptance_still_checks_version_and_age() {
        // An unsigned record of another version is never the one-time
        // exception: it is not resumed (its own dir, so the window-close of one
        // case does not mask the other).
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("marker").join("consumed");
        fs::write(
            dir.path().join(FILE_NAME),
            unsigned_bytes(&record_ver(single("node-7"), "1.4.40")),
        )
        .unwrap();
        let s = ResumeStore::new(
            Some(OwnedDir::new(dir.path(), &[])),
            keyed(*KEY),
            Some(marker.clone()),
        );
        s.load(None, "1.4.48", T + 5);
        assert_eq!(
            s.take("1.4.48", T + 6),
            None,
            "a non-1.4.47 record is not resumed"
        );

        // A 1.4.47 record older than the hour consumes the window but does not
        // resume.
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("marker").join("consumed");
        fs::write(
            dir.path().join(FILE_NAME),
            unsigned_bytes(&record_of(single("node-7"))),
        )
        .unwrap();
        let s = ResumeStore::new(
            Some(OwnedDir::new(dir.path(), &[])),
            keyed(*KEY),
            Some(marker.clone()),
        );
        s.load(None, "1.4.48", T + MAX_AGE_SECS + 1);
        assert_eq!(
            s.take("1.4.48", T + MAX_AGE_SECS + 2),
            None,
            "too old to resume"
        );
        assert!(marker.exists(), "but the window is closed");
    }

    /// LOW 3 (#287 review): the one-time window is closed on the FIRST
    /// `load_at_start` even when no unsigned record is present, so an attacker
    /// cannot plant one with a fresh `written_at` later.
    #[test]
    fn the_unsigned_window_closes_on_the_first_load_even_with_no_record() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("marker").join("consumed");
        let s = ResumeStore::new(
            Some(OwnedDir::new(dir.path(), &[])),
            keyed(*KEY),
            Some(marker.clone()),
        );
        // No record on disk at the first start.
        s.load(None, "1.4.48", T + 5);
        assert!(marker.exists(), "the window is closed on first load");

        // A record planted afterwards, even a genuine-looking 1.4.47 one, is
        // not resumed.
        fs::write(
            dir.path().join(FILE_NAME),
            unsigned_bytes(&record_of(single("attacker-node"))),
        )
        .unwrap();
        let s2 = ResumeStore::new(
            Some(OwnedDir::new(dir.path(), &[])),
            keyed(*KEY),
            Some(marker),
        );
        s2.load(None, "1.4.48", T + 6);
        assert_eq!(s2.take("1.4.48", T + 7), None, "the window stays closed");
    }

    /// R1: on Windows the one-time acceptance exists only on the first start
    /// after the installer upgraded a pre-MR-1721 install. On a fresh install
    /// (no upgrade marker) there is no window at all: an unsigned 1.4.47
    /// record planted there with a fresh `written_at` is dropped.
    #[test]
    fn a_fresh_install_accepts_no_unsigned_record() {
        let dir = tempfile::tempdir().unwrap();
        let admin = dir.path().join("admin-only");
        assert_eq!(
            windows_legacy_marker(&admin, "S-1-5-21-1", true),
            Some(admin.join("resume-unsigned-consumed-S-1-5-21-1"))
        );
        let marker = windows_legacy_marker(&admin, "S-1-5-21-1", false);
        assert_eq!(marker, None);

        fs::write(
            dir.path().join(FILE_NAME),
            unsigned_bytes(&record_of(single("attacker-node"))),
        )
        .unwrap();
        let s = ResumeStore::new(Some(OwnedDir::new(dir.path(), &[])), keyed(*KEY), marker);
        s.load(None, "1.4.48", T + 5);
        assert_eq!(
            s.take("1.4.48", T + 6),
            None,
            "a fresh install resumed a plant"
        );
        assert!(!dir.path().join(FILE_NAME).exists(), "the plant is deleted");
    }

    /// What `record` writes is signed, verifies with the key, and with that
    /// key only.
    #[test]
    fn a_record_is_written_signed() {
        let dir = tempfile::tempdir().unwrap();
        store(&dir).record(single("node-7"), "1.4.47", T);
        let signed: SignedRecord =
            serde_json::from_slice(&fs::read(dir.path().join(FILE_NAME)).unwrap()).unwrap();
        assert_eq!(signed.record, record_of(single("node-7")));
        assert!(verifies(&signed, &[KEY.to_vec()]));
        assert!(!verifies(&signed, &[OTHER.to_vec()]));
        assert!(!verifies(&signed, &[]));

        // A start whose key changed since (a reset settings key) drops it.
        let rekeyed = ResumeStore::new(
            Some(OwnedDir::new(dir.path(), &[])),
            keyed(*OTHER),
            Some(dir.path().join("marker").join("consumed")),
        );
        rekeyed.load(None, "1.4.48", T + 5);
        assert_eq!(rekeyed.take("1.4.48", T + 6), None);
    }

    /// No settings key yet: nothing is recorded (and none is minted).
    #[test]
    fn without_a_key_nothing_is_recorded() {
        let dir = tempfile::tempdir().unwrap();
        let s = ResumeStore::new(
            Some(OwnedDir::new(dir.path(), &[])),
            Box::new(Vec::new),
            Some(dir.path().join("marker").join("consumed")),
        );
        s.record(single("node-7"), "1.4.47", T);
        assert!(!dir.path().join(FILE_NAME).exists());
    }

    /// The MAC covers a label, so another value the settings key signs over
    /// the same bytes (settings.json's MAC is over the bare JSON) is not a
    /// record's.
    #[test]
    fn the_mac_is_bound_to_the_record_label() {
        let record = record_of(single("node-7"));
        let mut mac = Hmac::<Sha256>::new_from_slice(&*KEY).unwrap();
        mac.update(&serde_json::to_vec(&record).unwrap());
        let bare = hex::encode(mac.finalize().into_bytes());
        let signed = SignedRecord { record, hmac: bare };
        assert!(!verifies(&signed, &[KEY.to_vec()]));
    }

    /// The real store signs with the settings key and never mints one.
    #[test]
    fn the_store_signs_with_the_existing_settings_key() {
        let source = include_str!("update_resume.rs").replace('\r', "");
        let store = &source[source.find("static STORE: LazyLock<ResumeStore>").unwrap()..];
        let store = &store[..store.find("});").unwrap()];
        assert!(store.contains("crate::commands::settings::existing_signing_keys"));
    }

    /// Only an exit that skipped the teardown, outside a Windows shutdown,
    /// with a session on record, leaves one to resume.
    #[test]
    fn only_an_exit_without_the_teardown_keeps_the_session() {
        let on_record = || {
            Some(ConnectTarget::MultiHop {
                entry_id: "entry-1".into(),
                exit_id: "exit-2".into(),
            })
        };
        assert_eq!(
            kept_at_exit(false, false, on_record()),
            Some(ResumeTarget::MultiHop {
                entry_id: "entry-1".into(),
                exit_id: "exit-2".into()
            })
        );
        assert_eq!(
            kept_at_exit(true, false, on_record()),
            None,
            "the user quit"
        );
        assert_eq!(
            kept_at_exit(false, true, on_record()),
            None,
            "Windows shutdown"
        );
        assert_eq!(kept_at_exit(false, false, None), None, "no session");
    }

    /// The wire shape `parseResumeTarget` (src/lib/ipc.ts) reads.
    #[test]
    fn the_target_serializes_as_the_ui_reads_it() {
        assert_eq!(
            serde_json::to_value(single("node-7")).unwrap(),
            serde_json::json!({ "kind": "singleHop", "serverId": "node-7" })
        );
        assert_eq!(
            serde_json::to_value(ResumeTarget::of(&ConnectTarget::MultiHop {
                entry_id: "entry-1".into(),
                exit_id: "exit-2".into(),
            }))
            .unwrap(),
            serde_json::json!({ "kind": "multiHop", "entryId": "entry-1", "exitId": "exit-2" })
        );
    }

    fn body<'a>(source: &'a str, start: &str) -> &'a str {
        let from = &source[source.find(start).unwrap_or_else(|| panic!("{start}"))..];
        &from[..from.find("\n}").expect("end of fn")]
    }

    /// The in-app updater records the session before it ends it for the
    /// install, and forgets it when the install fails (the app keeps running,
    /// still this version).
    #[test]
    fn the_in_app_updater_records_before_the_teardown_and_forgets_a_failed_install() {
        let install = body(include_str!("updater.rs"), "pub async fn install_update(");
        let record = install
            .find("update_resume::record(target)")
            .expect("record");
        let end = install
            .find("end_session(&app, EndReason::Update)")
            .expect("teardown");
        let installing = install.find("update.install(bundle)").expect("install");
        let failed = install
            .find("if let Err(e) = installed")
            .expect("a failed install");
        assert!(installing < failed);
        let discard = install.find("update_resume::discard()").expect("discard");
        let recover = install
            .find("recover_from_failed_install(&app, resume")
            .expect("recover");
        assert!(record < end && end < failed && failed < discard && discard < recover);
    }

    /// Every end of a session except an update's discards the record.
    #[test]
    fn every_other_end_of_a_session_discards_the_record() {
        let end = body(include_str!("session.rs"), "pub async fn end_session(");
        let guard = end
            .find("if reason != EndReason::Update {")
            .expect("the Update exception");
        let discard = end
            .find("crate::commands::update_resume::discard()")
            .expect("discard");
        let teardown = end.find("spawn(tear_down(").expect("teardown");
        assert!(guard < discard && discard < teardown);
        // MR-3661: a quit, and nothing else, may leave a record on disk.
        let quit = end
            .find("if reason == EndReason::AppExit {")
            .expect("the quit");
        let leaves = end
            .find("crate::commands::update_resume::discard_at_exit();")
            .expect("its own discard");
        assert!(quit < leaves && leaves < guard);
        assert_eq!(end.matches("discard_at_exit").count(), 1);
    }

    /// main.rs loads the record at start, records at an exit that skipped the
    /// teardown, and registers the UI's take.
    #[test]
    fn main_loads_records_and_registers_the_take() {
        let main = include_str!("../main.rs");
        let setup = &main[main.find(".setup(|app| {").expect("setup")..];
        assert!(setup.contains("commands::update_resume::load_at_start();"));
        let handler = body(main, "fn ipc_handler()");
        assert!(handler.contains("commands::update_resume::take_update_resume,"));
        let run = &main[main.find(".run(|app_handle, event| {").expect("run")..];
        let exit = run.find("RunEvent::Exit").expect("RunEvent::Exit");
        let recorded = run
            .find("commands::update_resume::record_if_exit_kept_the_session(")
            .expect("record at exit");
        // What the record is told (the teardown flag as it stood BEFORE the
        // end of the run's own teardown claims it) is driven in
        // `utils::tests::the_end_of_the_run_records_then_tears_down_then_clears`.
        let end_of_run = run.find("utils::end_of_run(").expect("the end of the run");
        let requested = run.find("RunEvent::ExitRequested").expect("ExitRequested");
        assert!(exit < end_of_run && end_of_run < recorded && recorded < requested);
    }

    /// Review of #276, M1: the exit path records on Windows only. On macOS a
    /// plain Quit (Cmd+Q, the Dock, logout) reaches `RunEvent::Exit` with no
    /// `ExitRequested` too, and must never leave a session to resume.
    #[test]
    fn only_windows_records_at_exit() {
        let source = include_str!("update_resume.rs");
        let exit = body(
            source,
            "pub fn record_if_exit_kept_the_session(app: &AppHandle, teardown_started: bool) {",
        );
        let guard = exit
            .find("if !cfg!(target_os = \"windows\") {")
            .expect("the Windows-only guard");
        assert_eq!(exit[guard..].lines().nth(1).map(str::trim), Some("return;"));
        let first_statement = exit
            .lines()
            .skip(1)
            .map(str::trim)
            .find(|l| !l.is_empty() && !l.starts_with("//"))
            .expect("a statement");
        assert_eq!(first_statement, "if !cfg!(target_os = \"windows\") {");
        let state = exit
            .find("try_state::<AutoReconnectService>()")
            .expect("state");
        assert!(guard < state);
    }

    /// Review of #276, L1/L4: a new session on record lifts the discard, and
    /// every sign-in typed in by hand discards a pending resume.
    #[test]
    fn a_new_session_lifts_the_discard_and_a_manual_sign_in_discards() {
        let ar = include_str!("../vpn/auto_reconnect.rs");
        let method = &ar[ar.find("pub async fn store_last_config(").expect("method")..];
        let method = &method[..method.find("\n    }").expect("end of method")];
        assert!(method.contains("crate::commands::update_resume::session_started();"));

        let auth = include_str!("auth.rs");
        for login in [
            "login",
            "verify_2fa",
            "register_anonymous",
            "login_anonymous",
        ] {
            let f = body(auth, &format!("pub async fn {login}("));
            assert!(
                f.contains("crate::commands::update_resume::discard();"),
                "{login} does not discard a pending resume"
            );
        }
        let sso = body(include_str!("oauth.rs"), "pub async fn native_oauth_login(");
        assert!(sso.contains("crate::commands::update_resume::discard();"));
    }
}

/// MR-2089 (review of #327): off Windows the one-shot marker is root's own
/// (`root_state::STATE_DIR`) and is never created through a link at its
/// name. Unix only; tests.yml runs these unprivileged on Linux and macOS.
#[cfg(all(test, unix))]
mod root_write_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    const T: i64 = 1_791_000_000;

    fn mode(path: &Path) -> u32 {
        fs::symlink_metadata(path).unwrap().permissions().mode() & 0o777
    }

    /// A store in `dir` whose one-shot marker is `marker`.
    fn store(dir: &Path, marker: &Path) -> ResumeStore {
        ResumeStore::new(
            Some(OwnedDir::new(dir, &[])),
            Box::new(|| vec![vec![7; 32]]),
            Some(marker.to_path_buf()),
        )
    }

    /// An unsigned record of 1.4.47's, the one the window accepts once.
    fn plant_unsigned(dir: &Path) {
        let record = Record {
            version: LEGACY_UNSIGNED_VERSION.into(),
            written_at: T,
            target: ResumeTarget::SingleHop {
                server_id: "node-7".into(),
            },
        };
        fs::write(dir.join(FILE_NAME), serde_json::to_vec(&record).unwrap()).unwrap();
    }

    /// `<dir>/marker/consumed`, its folder ours alone.
    fn marker_in(dir: &Path) -> std::path::PathBuf {
        let folder = dir.join("marker");
        fs::create_dir(&folder).unwrap();
        fs::set_permissions(&folder, fs::Permissions::from_mode(0o700)).unwrap();
        folder.join("consumed")
    }

    #[test]
    fn the_marker_lives_in_the_root_only_state_directory() {
        assert_eq!(
            default_legacy_marker(),
            Some(Path::new(crate::utils::root_state::STATE_DIR).join("resume-unsigned-consumed"))
        );
    }

    /// The marker was `fs::write` by path after `exists()`, which a dangling
    /// link answers false: closing the window at every start created the file
    /// the link named, as root.
    #[test]
    fn closing_the_window_never_creates_a_file_through_a_link() {
        let dir = tempfile::tempdir().unwrap();
        let marker = marker_in(dir.path());
        let victim = dir.path().join("victim");
        std::os::unix::fs::symlink(&victim, &marker).unwrap();

        store(dir.path(), &marker).load(None, "1.4.48", T + 5);

        assert!(
            fs::symlink_metadata(&victim).is_err(),
            "created through the link"
        );
        assert!(fs::symlink_metadata(&marker)
            .unwrap()
            .file_type()
            .is_symlink());
    }

    /// The same link at the one-time acceptance: it was written through and
    /// the plant accepted. Anything at the marker's name is the window closed.
    #[test]
    fn a_link_on_the_marker_neither_is_written_through_nor_opens_the_window() {
        let dir = tempfile::tempdir().unwrap();
        let marker = marker_in(dir.path());
        let victim = dir.path().join("victim");
        std::os::unix::fs::symlink(&victim, &marker).unwrap();
        plant_unsigned(dir.path());

        let s = store(dir.path(), &marker);
        s.load(None, "1.4.48", T + 5);

        assert!(
            fs::symlink_metadata(&victim).is_err(),
            "created through the link"
        );
        assert_eq!(s.take("1.4.48", T + 6), None, "the plant was resumed");
    }

    /// The marker is owner-only from creation, in a folder made owner-only.
    #[test]
    fn the_marker_is_owner_only_in_a_folder_of_ours_alone() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("state").join("consumed");

        store(dir.path(), &marker).load(None, "1.4.48", T + 5);

        assert!(fs::symlink_metadata(&marker).unwrap().is_file());
        assert_eq!(mode(&marker), 0o600);
        assert_eq!(mode(marker.parent().unwrap()), 0o700);
    }

    /// A marker folder others can write is one they could empty: no marker is
    /// made there, and so nothing is accepted on the strength of one.
    #[test]
    fn a_marker_folder_others_can_write_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let marker = marker_in(dir.path());
        fs::set_permissions(marker.parent().unwrap(), fs::Permissions::from_mode(0o777)).unwrap();
        plant_unsigned(dir.path());

        let s = store(dir.path(), &marker);
        s.load(None, "1.4.48", T + 5);

        assert!(fs::symlink_metadata(&marker).is_err());
        assert_eq!(s.take("1.4.48", T + 6), None);
    }

    /// 1.4.48 kept the marker in `<data_dir>/BirdoVPN`. A window it closed
    /// there stays closed now that the marker lives in the state directory:
    /// otherwise the first start of this build would accept a planted
    /// unsigned record once more. With nothing there, the one-time window is
    /// what it was.
    #[test]
    fn a_window_an_earlier_version_closed_stays_closed() {
        let dir = tempfile::tempdir().unwrap();
        let old = dir.path().join("consumed-by-1.4.48");
        fs::write(&old, b"").unwrap();
        let marker = marker_in(dir.path());
        plant_unsigned(dir.path());

        carry_closed_window(Some(&old), &marker);

        assert!(marker_present(&marker));
        let s = store(dir.path(), &marker);
        s.load(None, "1.4.48", T + 5);
        assert_eq!(s.take("1.4.48", T + 6), None, "the window re-opened");

        // Control: nothing at the old name, so nothing is made, and the
        // record is accepted once.
        let dir = tempfile::tempdir().unwrap();
        let marker = marker_in(dir.path());
        plant_unsigned(dir.path());
        carry_closed_window(Some(&dir.path().join("absent")), &marker);
        carry_closed_window(None, &marker);
        assert!(!marker_present(&marker));
        let s = store(dir.path(), &marker);
        s.load(None, "1.4.48", T + 5);
        assert!(s.take("1.4.48", T + 6).is_some(), "the one-time window");
        assert!(marker_present(&marker));
    }
}
