//! Native keystore integration
//!
//! Securely stores authentication tokens and VPN keys in the platform keystore
//! (Windows Credential Manager / macOS Keychain / Linux Secret Service).

use keyring::Entry;
use zeroize::{Zeroize, Zeroizing};

#[cfg(target_os = "linux")]
use super::session_file::{SessionFile, StartWith};

// Build-time guard: refuse to compile against keyring's `mock` backend.
//
// keyring 3.x ships NO default features and picks its backend at compile time.
// With no `windows-native`/`apple-native`/secret-service feature enabled it
// resolves silently to `mock` — an in-memory store whose writes all succeed and
// whose reads all return NoEntry. Nothing errors; credentials simply evaporate.
// That is exactly what shipped as `keyring = "3.2"` (no features): tokens never
// reached any OS keystore, so every launch found no session, and the UI rendered
// a signed-in user with a blank identity ("Anonymous").
//
// These modules exist ONLY when the corresponding native backend is enabled, so
// referencing them turns that misconfiguration into a COMPILE error on every
// platform instead of a silent, ship-able data-loss bug. Do not delete: the
// runtime symptom is invisible without it.
#[allow(unused_imports)]
#[cfg(target_os = "macos")]
use keyring::macos as _keyring_native_backend_required;
#[allow(unused_imports)]
#[cfg(target_os = "linux")]
use keyring::secret_service as _keyring_native_backend_required;
#[allow(unused_imports)]
#[cfg(target_os = "windows")]
use keyring::windows as _keyring_native_backend_required;

const SERVICE_NAME: &str = "BirdoVPN";

/// Keys stored in credential manager
/// FIX-2-7: Removed stale WireguardPrivateKey variant. WireGuard private keys
/// are now generated client-side (FIX-1-1) and managed per-session, not persisted
/// in the credential store.
pub enum CredentialKey {
    AccessToken,
    RefreshToken,
}

impl CredentialKey {
    fn as_str(&self) -> &'static str {
        match self {
            CredentialKey::AccessToken => "access_token",
            CredentialKey::RefreshToken => "refresh_token",
        }
    }
}

/// Token pair for authentication
#[derive(Debug, Clone)]
pub struct TokenPair {
    pub access_token: String,
    pub refresh_token: String,
}

/// CR-1 FIX: Zeroize auth tokens from heap memory when TokenPair is dropped.
impl Drop for TokenPair {
    fn drop(&mut self) {
        self.access_token.zeroize();
        self.refresh_token.zeroize();
    }
}

pub struct CredentialStore;

/// A keystore call that failed.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct KeystoreError {
    pub(crate) text: String,
    /// The keystore could not be reached, or it broke off: it never came to an
    /// answer. False when it answered and refused, because it is locked or the
    /// user closed its question (MR-3369).
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) unreachable: bool,
}

impl KeystoreError {
    fn new(what: &str, error: keyring::Error) -> Self {
        Self {
            text: format!("{what}: {error}"),
            unreachable: matches!(error, keyring::Error::PlatformFailure(_)),
        }
    }
}

/// The keystore as [`SessionFile`] uses it: the real one, or a test's.
#[cfg(target_os = "linux")]
pub(crate) trait Keystore {
    fn store(&self, key: CredentialKey, value: &str) -> Result<(), KeystoreError>;
    fn delete(&self, key: CredentialKey) -> Result<(), KeystoreError>;
}

/// The Secret Service.
#[cfg(target_os = "linux")]
struct OsKeystore;

#[cfg(target_os = "linux")]
impl Keystore for OsKeystore {
    fn store(&self, key: CredentialKey, value: &str) -> Result<(), KeystoreError> {
        keystore_store(&key, value)
    }

    fn delete(&self, key: CredentialKey) -> Result<(), KeystoreError> {
        keystore_delete(&key)
    }
}

/// Run a keystore WRITE on tokio's blocking pool, after every write before it
/// (MR-3074). A write waits: the Secret Service and the macOS Keychain may ask
/// the user first, and Windows Credential Manager is an RPC. Done inline it
/// held an async worker for that long.
///
/// One at a time, in the order they were asked for: the two writes of a
/// sign-in and the two deletes of a Sign Out never mix. A caller cancelled
/// meanwhile does not stop a write that has begun.
pub(crate) async fn written<T: Send + 'static>(
    write: impl FnOnce() -> T + Send + 'static,
) -> Result<T, String> {
    static WRITES: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    crate::utils::locked_blocking(&WRITES, write).await
}

/// Store a string value in the keystore. Waits for the OS, as
/// [`keystore_delete`] and [`CredentialStore::retrieve`] do, so async code
/// calls the `_tokens` methods, or hands the call to [`written`].
fn keystore_store(key: &CredentialKey, value: &str) -> Result<(), KeystoreError> {
    let key_name = key.as_str();
    let entry = Entry::new(SERVICE_NAME, key_name)
        .map_err(|e| KeystoreError::new("Failed to create credential entry", e))?;

    entry
        .set_password(value)
        .map_err(|e| KeystoreError::new("Failed to store credential", e))?;

    tracing::debug!("Stored credential: {} (len={})", key_name, value.len());

    // Verify the write actually landed, in EVERY build, THROUGH A FRESH HANDLE.
    //
    // Two deliberate details, both learned from a real failure:
    //
    // 1. Not `#[cfg(debug_assertions)]`. This check used to be debug-only, so
    //    the builds users actually run never performed it. Credentials are
    //    written only at login and token refresh — a handful of times per
    //    session, never on a hot path — so the cost is irrelevant next to
    //    shipping a client that cannot remember a login.
    //
    // 2. A NEW `Entry`, not the one we just wrote through. keyring's in-memory
    //    `mock` backend keeps the secret inside the handle object, so reading
    //    back through the SAME handle succeeds even when nothing reached the
    //    OS keystore — a same-handle check would have sailed straight past the
    //    very bug this exists to catch. Only a second handle proves the value
    //    left the process.
    //
    // Callers treat a store failure as non-fatal (in-memory tokens still serve
    // the current session), so the worst case here is a loud log rather than
    // silent data loss.
    {
        let verifier = Entry::new(SERVICE_NAME, key_name)
            .map_err(|e| KeystoreError::new("Failed to open credential for verification", e))?;
        match verifier.get_password() {
            Ok(mut stored) => {
                // Verify content equality, not just length, then zeroize the
                // read-back copy so the credential does not linger on the heap.
                let matches = stored == value;
                stored.zeroize();
                if !matches {
                    tracing::error!(
                        "Credential verification failed: stored value != original (len {})",
                        value.len()
                    );
                    return Err(KeystoreError {
                        text: "Credential verification failed".to_string(),
                        unreachable: false,
                    });
                }
                tracing::debug!("Verified credential stored successfully: {}", key_name);
            }
            Err(e) => {
                tracing::error!("Credential verification failed - could not re-read: {}", e);
                return Err(KeystoreError::new("Failed to verify credential storage", e));
            }
        }
    }

    Ok(())
}

/// Delete a credential from the keystore
fn keystore_delete(key: &CredentialKey) -> Result<(), KeystoreError> {
    let entry = Entry::new(SERVICE_NAME, key.as_str())
        .map_err(|e| KeystoreError::new("Failed to create credential entry", e))?;

    match entry.delete_credential() {
        Ok(_) => {
            tracing::debug!("Deleted credential: {}", key.as_str());
            Ok(())
        }
        Err(keyring::Error::NoEntry) => Ok(()), // Already deleted
        Err(e) => Err(KeystoreError::new("Failed to delete credential", e)),
    }
}

/// The keystore calls themselves: `store` and `retrieve` wait for the OS, so
/// async code calls the `_tokens` methods, or hands them to [`written`].
impl CredentialStore {
    /// Store a string value securely: in the keystore, or on Linux in a file
    /// while the keystore cannot be reached (`SessionFile::store`, MR-3369)
    pub fn store(key: CredentialKey, value: &str) -> Result<(), String> {
        #[cfg(target_os = "linux")]
        {
            SessionFile::system().store(&OsKeystore, key, value)
        }
        #[cfg(not(target_os = "linux"))]
        {
            keystore_store(&key, value).map_err(|e| e.text)
        }
    }

    /// Retrieve a string value
    pub fn retrieve(key: CredentialKey) -> Result<Option<String>, String> {
        let entry = Entry::new(SERVICE_NAME, key.as_str())
            .map_err(|e| format!("Failed to create credential entry: {}", e))?;

        match entry.get_password() {
            Ok(value) => Ok(Some(value)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(format!("Failed to retrieve credential: {}", e)),
        }
    }

    // ========================================================================
    // Instance methods for Tauri State compatibility
    // ========================================================================

    /// Store access and refresh tokens (instance method for State<CredentialStore>)
    pub async fn store_tokens(&self, access: &str, refresh: &str) -> Result<(), String> {
        let access = Zeroizing::new(access.to_owned());
        let refresh = Zeroizing::new(refresh.to_owned());
        written(move || {
            // Refresh token FIRST (review P469-L2): a kill between the two writes must
            // never pair a new access token with an old, possibly consumed, refresh token.
            Self::store(CredentialKey::RefreshToken, &refresh)?;
            Self::store(CredentialKey::AccessToken, &access)
        })
        .await?
    }

    /// Get stored tokens (instance method for State<CredentialStore>)
    ///
    /// On the blocking pool, but not in line with the writes: a keystore that
    /// asks the user before it answers a READ must not hold up a Sign Out.
    pub async fn get_tokens(&self) -> Result<TokenPair, String> {
        // MR-3369: what the keyring has may be old. That is deleted first, and
        // a deletion is a write.
        #[cfg(target_os = "linux")]
        if SessionFile::system().keyring_is_old() {
            written(|| SessionFile::system().settle(&OsKeystore)).await?;
        }
        tokio::task::spawn_blocking(Self::read_tokens)
            .await
            .map_err(|e| format!("The keystore read did not run: {e}"))?
    }

    fn read_tokens() -> Result<TokenPair, String> {
        // While there is a file it is the newer one, and a keyring that is
        // marked as old is not read at all (`session_file`).
        #[cfg(target_os = "linux")]
        match SessionFile::system().start() {
            StartWith::File(tokens) => {
                tracing::trace!("get_tokens: got refresh_token from the sign-in file");
                return Ok(tokens);
            }
            StartWith::Nothing => {
                return Err("No access token to use: the keyring's may be an old one".to_string());
            }
            StartWith::Keyring => {}
        }

        tracing::trace!("get_tokens: retrieving access_token");
        let access = match Self::retrieve(CredentialKey::AccessToken) {
            Ok(Some(token)) => {
                tracing::trace!("get_tokens: got access_token (len={})", token.len());
                token
            }
            Ok(None) => {
                tracing::trace!("get_tokens: access_token is None");
                return Err("No access token stored".to_string());
            }
            Err(e) => {
                tracing::warn!("get_tokens: error retrieving access_token: {}", e);
                return Err(e);
            }
        };

        tracing::trace!("get_tokens: retrieving refresh_token");
        let mut access = access;
        let refresh = match Self::retrieve(CredentialKey::RefreshToken) {
            Ok(Some(token)) => {
                tracing::trace!("get_tokens: got refresh_token (len={})", token.len());
                token
            }
            Ok(None) => {
                tracing::trace!("get_tokens: refresh_token is None");
                // Zeroize the already-retrieved access token: the early return
                // bypasses TokenPair's Drop impl that would normally wipe it.
                access.zeroize();
                return Err("No refresh token stored".to_string());
            }
            Err(e) => {
                tracing::warn!("get_tokens: error retrieving refresh_token: {}", e);
                access.zeroize();
                return Err(e);
            }
        };

        tracing::trace!("get_tokens: successfully retrieved both tokens");
        Ok(TokenPair {
            access_token: access,
            refresh_token: refresh,
        })
    }

    /// Clear stored tokens (instance method for State<CredentialStore>)
    pub async fn clear_tokens(&self) -> Result<(), String> {
        written(|| {
            #[cfg(target_os = "linux")]
            {
                SessionFile::system().clear(&OsKeystore)
            }
            #[cfg(not(target_os = "linux"))]
            {
                keystore_delete(&CredentialKey::AccessToken)
                    .and_then(|()| keystore_delete(&CredentialKey::RefreshToken))
                    .map_err(|e| e.text)
            }
        })
        .await?
    }

    /// MR-3369: whether the sign-in is in the file, because the keystore could
    /// not be reached. Linux only.
    pub fn is_in_file(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            SessionFile::system().is_there()
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    }
}

/// MR-3369: only a keystore that never came to an answer counts as
/// unreachable. One that is locked, or whose question the user closed, said
/// no (`NoStorageAccess`: `decode_error` in keyring's secret_service.rs).
#[cfg(test)]
#[test]
fn a_keystore_that_answers_is_not_unreachable() {
    let because = || Box::new(std::io::Error::other("why"));
    let failed = KeystoreError::new("It", keyring::Error::PlatformFailure(because()));
    assert!(failed.unreachable);
    assert!(failed.text.starts_with("It: "), "{}", failed.text);
    for answered in [
        keyring::Error::NoStorageAccess(because()),
        keyring::Error::NoEntry,
        keyring::Error::TooLong("password".to_string(), 1),
    ] {
        assert!(!KeystoreError::new("It", answered).unreachable);
    }
}

// Its only test is Windows/macOS (see there), so the module is too: on Linux
// it would be an empty module with an unused `use super::*`.
#[cfg(all(test, any(target_os = "windows", target_os = "macos")))]
mod tests {
    use super::*;

    /// A credential written through one `Entry` handle must be readable through
    /// a DIFFERENT handle — i.e. it actually reached the OS keystore.
    ///
    /// This is the test that would have caught the mock-backend bug. keyring's
    /// `mock` builder hands back a brand-new empty credential for every
    /// `Entry::new`, so a write via one handle is invisible to the next and this
    /// assertion fails. Against a real keystore it passes. The previous version
    /// of this test was an empty body with a "run manually on Windows" comment,
    /// so it passed unconditionally while credentials were being discarded.
    ///
    /// Uses a dedicated probe service so it can never disturb the user's real
    /// stored tokens, and deletes what it writes. Gated to Windows/macOS: a
    /// headless Linux CI runner has no D-Bus session for Secret Service, and a
    /// skipped test is better than a flaky one that trains people to ignore it.
    #[test]
    fn credentials_survive_a_new_entry_handle() {
        const PROBE_SERVICE: &str = "BirdoVPN-backend-probe";
        const PROBE_USER: &str = "keystore-roundtrip";
        const PROBE_VALUE: &str = "birdo-probe-value-do-not-reuse";

        let writer = Entry::new(PROBE_SERVICE, PROBE_USER).expect("create probe entry");
        writer
            .set_password(PROBE_VALUE)
            .expect("write probe credential");

        // Deliberately a separate handle — this is the part the mock fails.
        let reader = Entry::new(PROBE_SERVICE, PROBE_USER).expect("reopen probe entry");
        let read_back = reader.get_password();

        // Clean up before asserting so a failure never leaves the probe behind.
        let _ = reader.delete_credential();

        assert_eq!(
            read_back.as_deref().ok(),
            Some(PROBE_VALUE),
            "credential did not survive a new Entry handle — keyring resolved to its \
             in-memory `mock` backend, meaning no login will ever persist. Enable the \
             platform's native backend feature in Cargo.toml."
        );
    }
}
