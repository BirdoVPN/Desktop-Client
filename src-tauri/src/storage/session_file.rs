//! MR-3369: the sign-in on a Linux system whose keyring does not answer the
//! app.
//!
//! WHY THIS EXISTS. The client runs as root on Linux (`utils::elevation`), and
//! the keyring (Secret Service) belongs to the signed-in user's session.
//! Newer systems refuse root there. Every write then failed, nothing was
//! remembered, and the user signed in again at every start.
//!
//! WHAT IS KEPT. The refresh token, and nothing else: it holds an internal
//! account id and no address or account number. The access token is not
//! written; the next start fetches a new one with the refresh token. Never a
//! password, never the 24-digit number.
//!
//! WHERE. A folder of its own under `/var/lib`, 0700, with one file, 0600,
//! made and checked by the rules of `utils::root_state` and read only while
//! nobody but root can read it. Not in `/var/lib/birdovpn`, which stays when
//! the package is removed: this one goes with it (linux/postrm.sh).
//!
//! WHEN. Only while the keyring cannot be reached. Each write asks the keyring
//! first, and the first one it takes deletes the file; every start writes,
//! because it renews the access token. A keyring that answers and says no (it
//! is locked, or the user closed its question) is the user's answer: nothing
//! goes into a file then.
//!
//! WHICH ONE IS NEWER. A refresh token works once, and the server reads an old
//! one as theft. So while there is a file, a new token goes into the file
//! before the keyring is asked: the file is never older than the keyring, and
//! where there is one it is what a start reads.
//!
//! THE MARKER. A keyring that missed a write or a deletion still has an older
//! token. Read and sent at a later start, it would look like theft, and the
//! server would end every session of the account, on the other devices too. So
//! an empty file, [`KEYRING_OLD`], then says that the keyring's copy must not
//! be used: a start deletes that copy first ([`SessionFile::settle`]), and
//! reads no token from the keyring until that has worked. The marker goes when
//! the keyring has deleted the old token or taken a new one, never before.
//!
//! A START WITHOUT ROOT may reach the user's keyring, but cannot look into
//! root's folder, so it cannot see the marker. The folder is deleted with the
//! last file in it: while it is there, what the keyring has may be old, and
//! such a start uses none of it. It cannot connect in any case
//! (`commands::session::connect_session_for`).

use std::fs::File;
use std::io::{self, Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use super::credentials::{CredentialKey, Keystore, KeystoreError, TokenPair};
use crate::utils::root_state;

/// The folder. `linux/postrm.sh` and docs/UNINSTALL.md name it too.
pub(crate) const SESSION_DIR: &str = "/var/lib/birdovpn-session";
const SESSION_FILE: &str = "session";
/// Written first, then renamed over [`SESSION_FILE`]: a start never finds half
/// a token.
const SESSION_NEW: &str = "session.new";
/// Empty: what the keyring has is old (see the module docs).
const KEYRING_OLD: &str = "keyring-is-old";
/// A refresh token has a few hundred bytes.
const MAX_BYTES: u64 = 8 * 1024;

fn refused(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, why)
}

/// Nobody but its owner can read `meta`'s file or folder.
fn check_secret(meta: &std::fs::Metadata) -> io::Result<()> {
    if meta.mode() & 0o077 != 0 {
        return Err(refused("other users can read it"));
    }
    Ok(())
}

pub(crate) struct SessionFile {
    dir: PathBuf,
}

/// Where a start finds the sign-in.
pub(crate) enum StartWith {
    File(TokenPair),
    /// Nowhere: the keyring's is old, or may be.
    Nothing,
    Keyring,
}

impl SessionFile {
    /// The one the app uses. Never in a test, not even one run as root: the
    /// tests of other modules reach this through `CredentialStore`.
    pub(crate) fn system() -> Self {
        Self::in_dir(Path::new(if cfg!(test) {
            "/nonexistent/birdovpn-session"
        } else {
            SESSION_DIR
        }))
    }

    fn in_dir(dir: &Path) -> Self {
        Self {
            dir: dir.to_path_buf(),
        }
    }

    fn path(&self) -> PathBuf {
        self.dir.join(SESSION_FILE)
    }

    /// The folder is there, a real one, and this user's. To a start without
    /// root the folder is another user's, and nothing here is touched.
    fn is_ours(&self) -> bool {
        // SAFETY: geteuid has no preconditions and cannot fail.
        let euid = unsafe { libc::geteuid() };
        std::fs::symlink_metadata(&self.dir).is_ok_and(|meta| meta.is_dir() && meta.uid() == euid)
    }

    /// The sign-in is in the file.
    pub(crate) fn is_there(&self) -> bool {
        self.is_ours() && std::fs::symlink_metadata(self.path()).is_ok()
    }

    /// The folder, for `--remove-leftovers-and-exit --with-app-data`; `None`
    /// when there is none of ours.
    pub(crate) fn folder(&self) -> Option<PathBuf> {
        self.is_ours().then(|| self.dir.clone())
    }

    fn write(&self, token: &str) -> io::Result<()> {
        if token.is_empty() || token.len() as u64 > MAX_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "not a refresh token",
            ));
        }
        root_state::ensure_private_dir(&self.dir)?;
        check_secret(&std::fs::symlink_metadata(&self.dir)?)?;
        let new = self.dir.join(SESSION_NEW);
        let written = root_state::create_new_private(&new)
            .and_then(|mut file| {
                file.write_all(token.as_bytes())?;
                file.sync_all()
            })
            .and_then(|()| std::fs::rename(&new, self.path()));
        if let Err(e) = written {
            let _ = std::fs::remove_file(&new);
            return Err(e);
        }
        self.sync_names();
        Ok(())
    }

    /// The names in the folder reach the disk too. Best effort: the files are
    /// in place either way.
    fn sync_names(&self) {
        let _ = File::open(&self.dir).and_then(|dir| dir.sync_all());
    }

    /// What the keyring has is old and must not be read.
    pub(crate) fn keyring_is_old(&self) -> bool {
        self.is_ours() && std::fs::symlink_metadata(self.dir.join(KEYRING_OLD)).is_ok()
    }

    /// The keyring missed a write or a deletion.
    fn mark_keyring_old(&self) -> io::Result<()> {
        if self.keyring_is_old() {
            return Ok(());
        }
        root_state::ensure_private_dir(&self.dir)?;
        root_state::create_new_private(&self.dir.join(KEYRING_OLD))?.sync_all()?;
        self.sync_names();
        Ok(())
    }

    /// The keyring has deleted the old token, or taken a new one.
    fn keyring_is_current(&self) {
        if let Err(e) = self.remove(&[KEYRING_OLD]) {
            tracing::warn!("The keyring's sign-in stays marked as old ({e})");
        }
    }

    /// The token; `None` when there is no file. An error for a folder or a
    /// file that is not ours alone, or that holds no token.
    fn read(&self) -> io::Result<Option<Zeroizing<String>>> {
        let file = match root_state::check_private_dir(&self.dir)
            .and_then(|()| root_state::open_private(&self.path()))
        {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        check_secret(&std::fs::symlink_metadata(&self.dir)?)?;
        let meta = file.metadata()?;
        check_secret(&meta)?;
        if meta.len() == 0 || meta.len() > MAX_BYTES {
            return Err(refused("it holds no refresh token"));
        }
        let mut token = Zeroizing::new(String::with_capacity(MAX_BYTES as usize));
        file.take(MAX_BYTES).read_to_string(&mut token)?;
        Ok(Some(token))
    }

    /// Delete the token.
    fn delete(&self) -> io::Result<()> {
        self.remove(&[SESSION_NEW, SESSION_FILE])
    }

    /// Delete `names` in the folder, and the folder with the last file in it.
    /// Nothing to do for a name that is not there, or when the folder is
    /// another user's.
    fn remove(&self, names: &[&str]) -> io::Result<()> {
        if !self.is_ours() {
            return Ok(());
        }
        let mut result = Ok(());
        for name in names {
            match std::fs::remove_file(self.dir.join(name)) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => result = Err(e),
            }
        }
        // Refused while anything is in it. A folder that stays empty costs a
        // start without root its sign-in, and nothing more.
        let _ = std::fs::remove_dir(&self.dir);
        result
    }

    /// Store `value` in `keystore`, or here while it cannot be reached (see
    /// the module docs).
    pub(crate) fn store(
        &self,
        keystore: &impl Keystore,
        key: CredentialKey,
        value: &str,
    ) -> Result<(), String> {
        match key {
            CredentialKey::RefreshToken => self.store_refresh(keystore, value),
            // The refresh token was stored just before it, in the file: the
            // next start needs no more.
            CredentialKey::AccessToken => match keystore.store(key, value) {
                Err(e) if e.unreachable && self.is_there() => Ok(()),
                stored => stored.map_err(|e| e.text),
            },
        }
    }

    fn store_refresh(&self, keystore: &impl Keystore, value: &str) -> Result<(), String> {
        // Into the file first, while there is one: a stop before the keyring
        // has answered must not leave the used token here.
        let mut kept = self.is_there();
        if kept {
            if let Err(e) = self.write(value) {
                tracing::warn!("The sign-in file could not be renewed ({e}), so it is deleted");
                kept = false;
                if let Err(e) = self.delete() {
                    tracing::error!("The old sign-in file could not be deleted ({e})");
                }
            }
        }
        let e = match keystore.store(CredentialKey::RefreshToken, value) {
            Ok(()) => {
                // The marker before the file: a stop between the two must not
                // leave a marker over the token the keyring has just taken.
                self.keyring_is_current();
                if let Err(e) = self.delete() {
                    tracing::warn!("The keyring has the sign-in, but its file stays ({e})");
                } else if kept {
                    tracing::info!("The keyring took the sign-in; its file is deleted");
                }
                return Ok(());
            }
            Err(e) => e,
        };
        // What the keyring has, if anything, is older than `value` now.
        let marked = self.mark_keyring_old();
        if kept || !e.unreachable {
            if let Err(e) = marked {
                tracing::warn!("The keyring's old sign-in could not be marked as old ({e})");
            }
            return if kept { Ok(()) } else { Err(e.text) };
        }
        match marked.and_then(|()| self.write(value)) {
            Ok(()) => {
                tracing::warn!(
                    "The keyring cannot be reached ({}), so the sign-in is kept in a file \
                     that only root can read",
                    e.text
                );
                Ok(())
            }
            Err(file) => Err(format!("{}; and not in a file either: {file}", e.text)),
        }
    }

    /// Before a start reads anything: delete what the marker calls old. The
    /// marker stays while the keyring does not do it. A write, so it runs in
    /// line with the others (`credentials::written`): it must never delete a
    /// token that a sign-in is storing.
    pub(crate) fn settle(&self, keystore: &impl Keystore) {
        if !self.keyring_is_old() {
            return;
        }
        match forget_in(keystore) {
            Ok(()) => {
                self.keyring_is_current();
                tracing::info!("The keyring's old sign-in is deleted");
            }
            Err(e) => tracing::warn!(
                "The keyring's old sign-in could not be deleted ({}); it is not used",
                e.text
            ),
        }
    }

    /// Where the sign-in is, after [`Self::settle`].
    pub(crate) fn start(&self) -> StartWith {
        match self.tokens() {
            Some(tokens) => StartWith::File(tokens),
            None if self.keyring_is_old() => StartWith::Nothing,
            // Root's folder, and we are not root: what is in it is not seen.
            None if root_state::is_roots_not_ours(&self.dir) => StartWith::Nothing,
            None => StartWith::Keyring,
        }
    }

    /// The sign-in to start with, when it is in the file. The access token is
    /// empty: the server refuses it, and the app renews it as it renews one
    /// that has run out. (Not the keyring's: it can be another account's.)
    fn tokens(&self) -> Option<TokenPair> {
        match self.read() {
            Ok(Some(refresh)) => Some(TokenPair {
                access_token: String::new(),
                refresh_token: refresh.to_string(),
            }),
            Ok(None) => None,
            Err(e) => {
                if self.is_ours() {
                    tracing::warn!("The sign-in file is not used: {e}");
                }
                None
            }
        }
    }

    /// Sign Out: the file goes, and both tokens in the keyring. What the
    /// keyring did not delete is marked as old and never used again; one that
    /// could not be reached is then no error, one that said no still is.
    pub(crate) fn clear(&self, keystore: &impl Keystore) -> Result<(), String> {
        let file = self
            .delete()
            .map_err(|e| format!("The sign-in file could not be deleted: {e}"));
        let keyring = match forget_in(keystore) {
            Ok(()) => {
                self.keyring_is_current();
                Ok(())
            }
            Err(e) => match self.mark_keyring_old() {
                Ok(()) if e.unreachable => {
                    tracing::info!(
                        "The keyring could not be reached at the Sign Out; a later start \
                         deletes what it has"
                    );
                    Ok(())
                }
                Ok(()) => Err(e.text),
                Err(marker) => Err(format!("{}; and not marked as old: {marker}", e.text)),
            },
        };
        file.and(keyring)
    }
}

/// Delete both tokens in the keyring. The error to tell of two: the keyring's
/// answer before no answer.
fn forget_in(keystore: &impl Keystore) -> Result<(), KeystoreError> {
    let mut failed: Option<KeystoreError> = None;
    for key in [CredentialKey::AccessToken, CredentialKey::RefreshToken] {
        if let Err(e) = keystore.delete(key) {
            if failed
                .as_ref()
                .is_none_or(|first| first.unreachable && !e.unreachable)
            {
                failed = Some(e);
            }
        }
    }
    failed.map_or(Ok(()), Err)
}

/// Linux only, unprivileged: the test user plays root, owning its scratch
/// folder. No test reaches a real keyring or `/var/lib`.
#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::os::unix::fs::{symlink, PermissionsExt};

    #[derive(Clone, Copy)]
    enum Keyring {
        Works,
        /// Refuses root: no connection.
        Unreachable,
        /// Answers and says no: locked, or its question was closed.
        SaysNo,
    }

    struct Fake {
        now: Cell<Keyring>,
        access: RefCell<Option<String>>,
        refresh: RefCell<Option<String>>,
        /// What the file held each time the keyring was asked to store, and
        /// whether the marker was there.
        file_when_asked: RefCell<Vec<Option<String>>>,
        marker_when_asked: RefCell<Vec<bool>>,
        file: PathBuf,
    }

    impl Fake {
        fn slot(&self, key: &CredentialKey) -> &RefCell<Option<String>> {
            match key {
                CredentialKey::AccessToken => &self.access,
                CredentialKey::RefreshToken => &self.refresh,
            }
        }

        fn answer(&self) -> Result<(), KeystoreError> {
            let (text, unreachable) = match self.now.get() {
                Keyring::Works => return Ok(()),
                Keyring::Unreachable => ("no connection", true),
                Keyring::SaysNo => ("locked", false),
            };
            Err(KeystoreError {
                text: text.to_owned(),
                unreachable,
            })
        }
    }

    impl Keystore for Fake {
        fn store(&self, key: CredentialKey, value: &str) -> Result<(), KeystoreError> {
            self.file_when_asked
                .borrow_mut()
                .push(std::fs::read_to_string(&self.file).ok());
            self.marker_when_asked
                .borrow_mut()
                .push(self.file.with_file_name(KEYRING_OLD).exists());
            self.answer()?;
            *self.slot(&key).borrow_mut() = Some(value.to_owned());
            Ok(())
        }

        fn delete(&self, key: CredentialKey) -> Result<(), KeystoreError> {
            self.answer()?;
            *self.slot(&key).borrow_mut() = None;
            Ok(())
        }
    }

    struct Bench {
        scratch: tempfile::TempDir,
        file: SessionFile,
        ring: Fake,
    }

    fn bench(now: Keyring) -> Bench {
        let scratch = tempfile::tempdir().unwrap();
        let file = SessionFile::in_dir(&scratch.path().join("birdovpn-session"));
        let ring = Fake {
            now: Cell::new(now),
            access: RefCell::new(None),
            refresh: RefCell::new(None),
            file_when_asked: RefCell::new(Vec::new()),
            marker_when_asked: RefCell::new(Vec::new()),
            file: file.path(),
        };
        Bench {
            scratch,
            file,
            ring,
        }
    }

    impl Bench {
        /// The two writes of a sign-in or a renewal, in the app's order.
        fn sign_in(&self, access: &str, refresh: &str) -> Result<(), String> {
            self.file
                .store(&self.ring, CredentialKey::RefreshToken, refresh)?;
            self.file
                .store(&self.ring, CredentialKey::AccessToken, access)
        }

        fn in_file(&self) -> Option<String> {
            std::fs::read_to_string(self.file.path()).ok()
        }

        fn starts_with(&self) -> Option<String> {
            self.file.tokens().map(|t| t.refresh_token.clone())
        }

        /// The next start: settle, then where the sign-in comes from.
        fn next_start(&self) -> String {
            self.file.settle(&self.ring);
            match self.file.start() {
                StartWith::File(pair) => format!("file {}", pair.refresh_token),
                StartWith::Nothing => "nothing".to_owned(),
                StartWith::Keyring => format!("keyring {:?}", self.ring_has().1),
            }
        }

        fn ring_has(&self) -> (Option<String>, Option<String>) {
            (
                self.ring.access.borrow().clone(),
                self.ring.refresh.borrow().clone(),
            )
        }
    }

    fn some(text: &str) -> Option<String> {
        Some(text.to_owned())
    }

    fn mode(path: &Path) -> u32 {
        std::fs::symlink_metadata(path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777
    }

    fn set_mode(path: &Path, mode: u32) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn a_keyring_that_works_never_makes_a_file() {
        let b = bench(Keyring::Works);
        b.sign_in("a1", "r1").unwrap();
        assert!(!b.file.dir.exists(), "not even the folder");
        assert!(b.file.tokens().is_none());
        assert_eq!(b.ring_has(), (some("a1"), some("r1")));
    }

    #[test]
    fn without_a_keyring_only_the_refresh_token_is_in_a_private_file() {
        let b = bench(Keyring::Unreachable);
        b.sign_in("the-access-token", "r1").unwrap();
        assert!(b.file.is_there());
        assert_eq!(b.in_file(), some("r1"), "the token and no more");
        assert_eq!(mode(&b.file.dir), 0o700);
        assert_eq!(mode(&b.file.path()), 0o600);
        let mut names: Vec<_> = std::fs::read_dir(&b.file.dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        names.sort();
        assert_eq!(
            names,
            [KEYRING_OLD, SESSION_FILE],
            "the token and the marker"
        );
        let marker = b.file.dir.join(KEYRING_OLD);
        assert_eq!(std::fs::read(&marker).unwrap(), b"", "the marker is empty");
        assert_eq!(mode(&marker), 0o600);
        let pair = b.file.tokens().unwrap();
        assert_eq!(pair.refresh_token, "r1");
        assert_eq!(pair.access_token, "", "the next start fetches one");
    }

    /// A locked keyring, or a question the user closed: their answer.
    #[test]
    fn a_keyring_that_says_no_is_not_worked_around() {
        let b = bench(Keyring::SaysNo);
        assert_eq!(b.sign_in("a1", "r1"), Err("locked".to_string()));
        assert!(!b.file.is_there());
        assert_eq!(b.in_file(), None);
    }

    /// The keyring worked, and then could not be reached: what it has is a
    /// token that was used up since. No start sends it, whatever the keyring
    /// answers, and the first one on which it works deletes it.
    #[test]
    fn after_a_sign_out_the_keyrings_old_token_is_never_used() {
        let b = bench(Keyring::Works);
        b.sign_in("a1", "r1").unwrap();
        b.ring.now.set(Keyring::Unreachable);
        b.sign_in("a2", "r2").unwrap();
        assert_eq!(b.next_start(), "file r2");
        assert_eq!(b.file.clear(&b.ring), Ok(()));
        assert_eq!(b.ring_has(), (some("a1"), some("r1")), "still there");
        assert_eq!(b.next_start(), "nothing");
        b.ring.now.set(Keyring::SaysNo);
        assert_eq!(b.next_start(), "nothing");
        b.ring.now.set(Keyring::Works);
        assert_eq!(b.next_start(), "keyring None", "deleted first");
        assert_eq!(b.ring_has(), (None, None));
        assert!(!b.file.keyring_is_old(), "and the marker is gone");
    }

    /// The same when the sign-in was in the keyring itself, and when the
    /// keyring answers no.
    #[test]
    fn a_sign_out_the_keyring_did_not_carry_out_is_remembered() {
        for (now, told) in [
            (Keyring::Unreachable, Ok(())),
            (Keyring::SaysNo, Err("locked".to_string())),
        ] {
            let b = bench(Keyring::Works);
            b.sign_in("a1", "r1").unwrap();
            b.ring.now.set(now);
            assert_eq!(b.file.clear(&b.ring), told);
            assert_eq!(b.next_start(), "nothing");
            b.ring.now.set(Keyring::Works);
            assert_eq!(b.next_start(), "keyring None");
        }
    }

    /// A new sign-in takes the marker away only once the keyring has its
    /// token: not before it is asked, and not while the token is in the file.
    #[test]
    fn the_marker_goes_when_the_keyring_has_the_new_token() {
        let b = bench(Keyring::Works);
        b.sign_in("a1", "r1").unwrap();
        b.ring.now.set(Keyring::Unreachable);
        b.file.clear(&b.ring).unwrap();
        b.sign_in("a2", "r2").unwrap();
        assert!(
            b.file.keyring_is_old(),
            "r2 is in the file, r1 in the keyring"
        );
        b.ring.now.set(Keyring::Works);
        b.ring.marker_when_asked.borrow_mut().clear();
        b.sign_in("a3", "r3").unwrap();
        assert_eq!(*b.ring.marker_when_asked.borrow(), [true, false]);
        assert_eq!(b.next_start(), format!("keyring {:?}", some("r3")));
    }

    /// A renewal the keyring refuses: its token is used up all the same.
    #[test]
    fn a_renewal_the_keyring_refused_leaves_no_used_token_to_read() {
        let b = bench(Keyring::Works);
        b.sign_in("a1", "r1").unwrap();
        b.ring.now.set(Keyring::SaysNo);
        assert!(b.sign_in("a2", "r2").is_err());
        assert_eq!(b.in_file(), None);
        assert_eq!(b.next_start(), "nothing");
    }

    /// A start without root reads nothing from the keyring while root's folder
    /// is there, and reads it as ever when there is none. "/" stands in for
    /// that folder: root's, and no file of ours in it. A run as root sees its
    /// own folder there, without a marker.
    #[test]
    fn a_start_without_root_uses_no_keyring_that_may_be_old() {
        // SAFETY: geteuid has no preconditions and cannot fail.
        let is_root = unsafe { libc::geteuid() } == 0;
        let roots = SessionFile::in_dir(Path::new("/")).start();
        assert_eq!(matches!(roots, StartWith::Nothing), !is_root);
        assert_eq!(matches!(roots, StartWith::Keyring), is_root);

        let b = bench(Keyring::Works);
        assert!(!b.file.dir.exists());
        assert!(matches!(b.file.start(), StartWith::Keyring), "no folder");
    }

    /// So the folder is there only while the keyring may be old: it goes when
    /// the keyring has taken the sign-in, and when it has deleted the old one.
    #[test]
    fn the_folder_goes_with_the_last_file_in_it() {
        let b = bench(Keyring::Unreachable);
        b.sign_in("a1", "r1").unwrap();
        assert!(b.file.dir.exists());
        b.ring.now.set(Keyring::Works);
        b.sign_in("a2", "r2").unwrap();
        assert!(!b.file.dir.exists(), "the keyring took the sign-in");

        b.ring.now.set(Keyring::Unreachable);
        b.file.clear(&b.ring).unwrap();
        assert!(b.file.keyring_is_old(), "the marker keeps it");
        b.ring.now.set(Keyring::Works);
        assert_eq!(b.next_start(), "keyring None");
        assert!(!b.file.dir.exists(), "the keyring deleted the old one");
    }

    /// Without a folder there is no marker, and the Sign Out says so.
    #[test]
    fn a_marker_that_cannot_be_left_is_told() {
        let b = bench(Keyring::Unreachable);
        let nowhere = SessionFile::in_dir(&b.scratch.path().join("missing").join("folder"));
        let told = nowhere.clear(&b.ring).unwrap_err();
        assert!(
            told.starts_with("no connection; and not marked as old: "),
            "{told}"
        );
    }

    /// The start settles before it reads, and in line with the writes.
    #[test]
    fn a_start_settles_first() {
        let source = include_str!("credentials.rs");
        let get = &source[source.find("pub async fn get_tokens(").expect("get_tokens")..];
        let get = &get[..get.find("\n    }").expect("its end")];
        let settles = get
            .find("written(|| SessionFile::system().settle(&OsKeystore))")
            .expect("it settles");
        assert!(settles < get.find("Self::read_tokens").expect("it reads"));
    }

    #[test]
    fn the_first_write_the_keyring_takes_deletes_the_file() {
        let b = bench(Keyring::Unreachable);
        b.sign_in("a1", "r1").unwrap();
        b.ring.now.set(Keyring::Works);
        // The start: r1 from the file, renewed, and the new pair stored.
        assert_eq!(b.starts_with(), some("r1"));
        b.sign_in("a2", "r2").unwrap();
        assert!(!b.file.is_there());
        assert_eq!(b.ring_has(), (some("a2"), some("r2")));
        assert!(b.file.tokens().is_none(), "the keyring's from now on");
    }

    /// While there is a file it holds the new token BEFORE the keyring is
    /// asked, so a stop at any moment leaves no used token in the file.
    #[test]
    fn the_file_is_never_older_than_the_keyring() {
        let b = bench(Keyring::Unreachable);
        b.sign_in("a1", "r1").unwrap();
        b.sign_in("a2", "r2").unwrap();
        assert_eq!(b.in_file(), some("r2"));
        b.ring.now.set(Keyring::Works);
        b.ring.file_when_asked.borrow_mut().clear();
        b.sign_in("a3", "r3").unwrap();
        assert_eq!(
            *b.ring.file_when_asked.borrow(),
            [some("r3"), None],
            "r3 is in the file when the keyring gets it, and the file is gone after"
        );
        // The keyring's older token is not what a start reads.
        b.ring.now.set(Keyring::Unreachable);
        b.sign_in("a4", "r4").unwrap();
        assert_eq!(b.ring_has().1, some("r3"));
        assert_eq!(b.starts_with(), some("r4"));
    }

    /// The file is in use and the keyring answers no: the sign-in stays where
    /// it is.
    #[test]
    fn a_sign_in_in_the_file_stays_there_while_the_keyring_says_no() {
        let b = bench(Keyring::Unreachable);
        b.sign_in("a1", "r1").unwrap();
        b.ring.now.set(Keyring::SaysNo);
        b.file
            .store(&b.ring, CredentialKey::RefreshToken, "r2")
            .unwrap();
        assert_eq!(b.starts_with(), some("r2"));
    }

    #[test]
    fn an_access_token_alone_is_never_written_and_its_failure_is_told() {
        let b = bench(Keyring::Unreachable);
        assert_eq!(
            b.file.store(&b.ring, CredentialKey::AccessToken, "a1"),
            Err("no connection".to_string())
        );
        assert!(!b.file.dir.exists());
    }

    #[test]
    fn a_sign_out_deletes_the_file_and_what_the_keyring_has() {
        let b = bench(Keyring::Unreachable);
        b.sign_in("a1", "r1").unwrap();
        std::fs::write(b.file.dir.join(SESSION_NEW), "left by a crash").unwrap();
        assert_eq!(b.file.clear(&b.ring), Ok(()));
        assert!(!b.file.is_there());
        assert!(!b.file.dir.join(SESSION_NEW).exists());
        assert!(b.file.tokens().is_none());

        // A keyring that works is cleared too, both of its tokens.
        b.ring.now.set(Keyring::Works);
        b.sign_in("a2", "r2").unwrap();
        assert_eq!(b.file.clear(&b.ring), Ok(()));
        assert_eq!(b.ring_has(), (None, None));

        // And one that says no is told; the file goes all the same.
        b.ring.now.set(Keyring::Unreachable);
        b.sign_in("a3", "r3").unwrap();
        b.ring.now.set(Keyring::SaysNo);
        assert_eq!(b.file.clear(&b.ring), Err("locked".to_string()));
        assert!(!b.file.is_there());
    }

    /// A signed-in bench whose file is good, for the tests that spoil it.
    fn in_use() -> Bench {
        let b = bench(Keyring::Unreachable);
        b.sign_in("a1", "r1").unwrap();
        assert_eq!(b.starts_with(), some("r1"));
        b
    }

    #[test]
    fn a_file_others_can_read_or_write_is_not_used() {
        for wrong in [0o640, 0o604, 0o620, 0o602] {
            let b = in_use();
            set_mode(&b.file.path(), wrong);
            assert_eq!(b.starts_with(), None, "file mode {wrong:o}");
            assert_eq!(b.next_start(), "nothing", "nor the keyring's older one");
        }
        for wrong in [0o750, 0o705, 0o770, 0o777] {
            let b = in_use();
            set_mode(&b.file.dir, wrong);
            assert_eq!(b.starts_with(), None, "folder mode {wrong:o}");
            assert!(b.file.write("r2").is_err(), "nor written ({wrong:o})");
            assert_eq!(b.file.clear(&b.ring), Ok(()), "a Sign Out deletes it");
            assert!(!b.file.path().exists());
        }
    }

    #[test]
    fn a_link_or_a_file_without_a_token_is_not_used() {
        let b = in_use();
        let elsewhere = b.scratch.path().join("elsewhere");
        std::fs::write(&elsewhere, "r9").unwrap();
        set_mode(&elsewhere, 0o600);
        std::fs::remove_file(b.file.path()).unwrap();
        symlink(&elsewhere, b.file.path()).unwrap();
        assert_eq!(b.starts_with(), None, "a link");
        b.file.write("r2").unwrap();
        assert_eq!(b.starts_with(), some("r2"), "a file took its place");
        assert_eq!(std::fs::read_to_string(&elsewhere).unwrap(), "r9");

        for bad in [String::new(), "x".repeat(MAX_BYTES as usize + 1)] {
            let b = in_use();
            std::fs::write(b.file.path(), &bad).unwrap();
            assert_eq!(b.starts_with(), None, "{} bytes", bad.len());
            assert!(b.file.write(&bad).is_err(), "{} bytes", bad.len());
        }
    }

    /// A file that cannot be renewed does not keep the used token.
    #[test]
    fn a_file_that_cannot_be_renewed_is_deleted() {
        let b = in_use();
        // A folder at the second file's name: the second file cannot be made.
        std::fs::create_dir(b.file.dir.join(SESSION_NEW)).unwrap();
        b.ring.now.set(Keyring::SaysNo);
        assert!(b
            .file
            .store(&b.ring, CredentialKey::RefreshToken, "r2")
            .is_err());
        assert_eq!(b.starts_with(), None, "r1 is used up: never read again");
    }

    /// The package's removal deletes the folder, at `apt remove` already and
    /// not at an upgrade, and the page about removal names it.
    #[test]
    fn the_package_and_the_page_know_the_folder() {
        let script = include_str!("../../linux/postrm.sh");
        let at = script
            .find("    remove | purge)")
            .expect("remove and purge");
        let end = at + script[at..].find("esac").expect("its end");
        let line = format!("rm -rf -- {SESSION_DIR} ");
        assert!(script[at..end].contains(&line), "{line}");
        assert_eq!(script.matches(&line).count(), 1);
        assert!(!script.contains("upgrade)"), "an upgrade keeps it");
        assert!(include_str!("../../../docs/UNINSTALL.md").contains(SESSION_DIR));
    }
}
