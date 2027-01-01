//! Secure storage module
//!
//! Stores sensitive data in the platform's native keystore: Windows Credential
//! Manager, macOS Keychain, or the Linux Secret Service (GNOME Keyring/KWallet).
//! The backend is selected at COMPILE time by the per-target `keyring` features
//! in Cargo.toml — see the guard at the top of `credentials.rs`.
//!
//! MR-3369: on Linux the sign-in is kept in a file that only root can read
//! while that keystore cannot be reached (`session_file.rs`).

pub mod credentials;
#[cfg(target_os = "linux")]
pub(crate) mod session_file;

pub use credentials::CredentialStore;
