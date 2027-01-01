//! Settings commands
//!
//! Handles user preferences and application settings.
//! FIX-1-7: Settings files are HMAC-protected to detect tampering.
//! The random HMAC key lives where only the elevated client can read it: on
//! Windows in the admin-only `%ProgramData%\BirdoVPN` (MR-1721,
//! `protected_key`), on macOS and Linux in the OS credential store and a
//! 0600 file in root's own config directory (`get_hmac_key`).
//!
//! MR-2004: a signature says WHO wrote the file, not WHEN. On Windows
//! settings.json sits in the user's %APPDATA%, so a same-user process could
//! put back an older file this app genuinely signed (one from a day the user
//! had the kill switch off, say) and have it applied. The MACs the file has
//! held are kept beside the key, in the admin-only directory ([`MacLedger`]),
//! and a file whose MAC was written over since is refused like a tampered
//! one. The ledger knows only what it saw: a file signed before it existed
//! (by a build before 1.4.49), or one more than [`MAC_LEDGER_LEN`] saves old,
//! can each be put back and applied ONCE, and is refused after that. macOS
//! and Linux keep no ledger: there the file, its key file and the process
//! are all root's, so whoever can put an old file back can as well sign a
//! new one.

// digest 0.11 moved `new_from_slice` off the `Mac` trait and onto `KeyInit`,
// so the constructor needs its own import now.
use hmac::{Hmac, KeyInit, Mac};
use keyring::Entry;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::fs;
use std::path::{Path, PathBuf};
use tauri::{AppHandle, Manager};

use crate::commands::ipc_error::{IpcError, IpcErrorCode};
use crate::utils::safe_fs::OwnedDir;

type HmacSha256 = Hmac<Sha256>;

const SETTINGS_HMAC_SERVICE: &str = "BirdoVPN";
const SETTINGS_HMAC_KEY_NAME: &str = "settings_hmac_key";

/// Wrapper that stores settings alongside an HMAC for integrity verification
#[derive(Debug, Serialize, Deserialize)]
struct SignedSettings {
    settings: AppSettings,
    hmac: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppSettings {
    /// Start Birdo VPN when Windows starts
    pub autostart: bool,
    /// Start minimized to system tray
    pub start_minimized: bool,
    /// Enable kill switch (block all traffic if VPN disconnects).
    /// User preference — defaults ON (serde default_true + Default), but the user
    /// may turn it OFF in VPN Settings. When OFF, connect does not arm the
    /// firewall block and an unexpected drop is NOT failed closed.
    #[serde(default = "default_true")]
    pub killswitch_enabled: bool,
    /// Show notifications for connection events
    pub notifications_enabled: bool,
    /// Auto-connect on startup
    pub auto_connect: bool,
    /// Preferred server ID for auto-connect (None = best server)
    pub preferred_server_id: Option<String>,
    /// The country of `preferred_server_id` when the USER chose it (MR-2513):
    /// tray Quick Connect never leaves it without a click, even once that
    /// server is gone from the list. `None` when the client chose the server,
    /// or before the UI's preferred-server mirror recorded it.
    ///
    /// Omitted while `None`, for the HMAC reason given at `dns_filtering`: a
    /// settings.json from an earlier build (no such key) re-serializes to the
    /// same bytes, so its signature still verifies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preferred_server_country: Option<String>,
    /// Enable kill-switch exceptions (field keeps the historical
    /// split-tunnel name for settings-file/HMAC compat)
    pub split_tunneling_enabled: bool,
    /// Apps exempt from the kill-switch block (WFP permits — traffic still
    /// routes through the VPN while connected; see wfp.rs)
    pub split_tunnel_apps: Vec<String>,
    /// DNS servers to use while connected (None = use VPN's DNS)
    pub custom_dns: Option<Vec<String>>,
    /// Protocol preference. `#[serde(default)]` is REQUIRED: the frontend's
    /// settingsToRust() has never sent this field, so without a default every
    /// save_settings() call fails deserialization at the command boundary with
    /// "missing field `protocol`" — silently breaking ALL persistence (custom
    /// port, MTU, split-tunnel apps never reached the connect path). Protocol has
    /// a single Wireguard variant (`#[default]`), so a missing value is correct.
    #[serde(default)]
    pub protocol: Protocol,
    /// Allow LAN access while connected (printers, NAS, etc.)
    #[serde(default)]
    pub local_network_sharing: bool,
    /// WireGuard port: "auto", the only value since MR-920 took the choice
    /// away. The relays accept WireGuard on 51820 only, which is what the
    /// server's endpoint names. "51820", "53" and custom numbers saved by
    /// earlier builds are migrated to "auto" on load (`migrate_wireguard_port`).
    #[serde(default = "default_wireguard_port")]
    pub wireguard_port: String,
    /// WireGuard MTU: 0 = automatic (server default), 1280-1500 = custom
    #[serde(default)]
    pub wireguard_mtu: u16,
    /// Enable Xray Reality stealth tunnel (bypass DPI/censorship)
    #[serde(default)]
    pub stealth_mode: bool,
    /// Enable BirdoPQ (an ML-KEM-1024 post-quantum PSK for WireGuard; see
    /// `vpn/birdo_pq.rs`). ON by default for all users (available on every
    /// plan, negligible overhead).
    #[serde(default = "default_true")]
    pub quantum_protection: bool,
    /// BirdoShield (OPEN-WORK D18): ask the server to resolve this device's
    /// DNS through the fleet's filtering resolver (ads, trackers, malware
    /// domains). OFF by default, available on every plan, sent as the
    /// per-device `dnsFiltering` connect flag on both dial paths — absent
    /// when off, so a body from a user who never touched it is byte-identical
    /// to 1.4.42's. Applies on the next connect (same semantics as stealth).
    ///
    /// `skip_serializing_if = is_false` is what keeps every existing install's
    /// HMAC valid across this upgrade: `load_settings_sync` verifies the
    /// signature over a RE-serialization of the parsed struct, so a field
    /// that always serializes would turn every 1.4.42-signed settings.json
    /// (multi-hop fields present, no `dns_filtering`) into a "tampering"
    /// quarantine + reset — the `LegacyAppSettingsV1` fallback cannot save it
    /// either, since that shape predates multi-hop. Omitting the key while it
    /// holds its default reproduces the old bytes exactly; only a file that
    /// was signed WITH the field (by this build, value true) carries it.
    #[serde(default, skip_serializing_if = "is_false")]
    pub dns_filtering: bool,
    /// RETIRED in 1.4.57: the app sends no crash or error reports. Nothing
    /// reads this and nothing sets it.
    ///
    /// It is still parsed because it was SIGNED. A user of 1.4.45 to 1.4.56
    /// who turned crash reports on has `"crash_reports_enabled":true` in the
    /// bytes the signature covers, and the check re-serializes this struct, in
    /// this field order. Without the field serde drops the key, the bytes
    /// differ, and the whole file reads as tampered: set aside, and every
    /// setting of that user back to its default.
    ///
    /// [`retire_crash_choice`] clears it on load and the file is saved once
    /// without the key, so a stored "yes" ends with the first start. Removing
    /// the field costs everyone who still updates from such a file their
    /// settings.
    #[serde(default, skip_serializing_if = "is_false")]
    pub crash_reports_enabled: bool,
    /// Keep a diagnostic log on this device (MR-808): `birdo.log` and the
    /// local crash files, described in `utils::file_log`. Off means nothing
    /// more is written; files already there stay until "Delete Logs Now" or
    /// the 7-day retention sweep. Applied live by `utils::file_log::apply`, at
    /// startup and on every save.
    ///
    /// ON by default, which is how every build before this one behaved. The
    /// log never leaves the device unless the user sends it; a release build
    /// keeps only INFO and above with addresses redacted, for at most
    /// `log_retention::MAX_LOG_AGE_DAYS` days; and it is the only diagnostic a
    /// release GUI build has (no console, and the app sends no crash
    /// reports), so with it off by default the first failure a user reports
    /// would have left no trace anywhere. The privacy policy's "no connection
    /// logs" is about Birdo's servers and account system, which this file
    /// never reaches. A session whose settings cannot be verified runs with it
    /// OFF, not on this default ([`file_logging_for_session`]): a default
    /// must never override a user's "off".
    ///
    /// `skip_serializing_if = is_true` is the `dns_filtering` HMAC rule
    /// mirrored for a default-ON field: every existing settings.json (no such
    /// key) must re-serialize byte-identically, or the upgrade would be
    /// quarantined as tampering and reset. Only an "off" is written.
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub file_logging_enabled: bool,
    /// LOCKDOWN: always-on kill switch (Mullvad-style). When true the WFP
    /// block-all stays active the entire time the tunnel is up, permitting
    /// tunneled traffic by interface so there is ZERO leak window — including
    /// across reconnects.
    ///
    /// ON by default. The reactive (block-only-during-reconnect-gap) mode holds
    /// traffic in the tunnel with ROUTING alone during steady-state Connected,
    /// which is decloakable by TunnelVision (CVE-2024-3661): a rogue DHCP
    /// server pushing option-121 classless routes installs more-specific routes
    /// on the physical NIC that win longest-prefix-match and steer traffic
    /// around the tunnel below the WireGuard layer — WITHOUT dropping the
    /// tunnel, so the reactive switch never triggers. The always-on interface-
    /// scoped WFP block cannot be bypassed that way (option-121 routes can't move
    /// traffic past a block keyed on the physical interface). Fail-safe:
    /// activate_blocking() refuses to install a block-all when the tunnel LUID is
    /// unknown (wfp.rs), and arm() disarms + the connect is best-effort on any
    /// activation error, so lockdown can never brick or block a connect — worst
    /// case it degrades to the reactive behavior. Trade-off: LAN devices on the
    /// physical NIC are blocked unless local_network_sharing is enabled.
    #[serde(default = "default_true")]
    pub lockdown_mode: bool,
    /// Multi-hop (double VPN) armed state. The frontend has always sent these
    /// three fields (helpers.ts settingsToRust) — before they existed here,
    /// serde silently dropped them, so the user's multi-hop arm + entry/exit
    /// selection was wiped on every settings round-trip/restart.
    #[serde(default)]
    pub multi_hop_enabled: bool,
    /// Entry node ID for multi-hop (None = not selected)
    #[serde(default)]
    pub multi_hop_entry_node_id: Option<String>,
    /// Exit node ID for multi-hop (None = not selected)
    #[serde(default)]
    pub multi_hop_exit_node_id: Option<String>,
}

/// The exact `AppSettings` shape (fields + order + serde attributes) BEFORE the
/// multi-hop fields were added. Used ONLY as an HMAC-verification fallback:
/// `get_settings` verifies the HMAC over a RE-serialization of the parsed
/// struct, so a settings file signed by an older build re-serializes with the
/// new fields included and fails the primary check. Without this fallback,
/// every existing install would silently reset to defaults on upgrade (losing
/// split-tunnel apps, autostart, DNS, …). When fields are added to
/// `AppSettings` again, snapshot the pre-change shape here the same way.
#[derive(Debug, Serialize, Deserialize)]
struct LegacyAppSettingsV1 {
    autostart: bool,
    start_minimized: bool,
    #[serde(default = "default_true")]
    killswitch_enabled: bool,
    notifications_enabled: bool,
    auto_connect: bool,
    preferred_server_id: Option<String>,
    split_tunneling_enabled: bool,
    split_tunnel_apps: Vec<String>,
    custom_dns: Option<Vec<String>>,
    protocol: Protocol,
    #[serde(default)]
    local_network_sharing: bool,
    #[serde(default = "default_wireguard_port")]
    wireguard_port: String,
    #[serde(default)]
    wireguard_mtu: u16,
    #[serde(default)]
    stealth_mode: bool,
    #[serde(default = "default_true")]
    quantum_protection: bool,
    #[serde(default)]
    lockdown_mode: bool,
}

impl From<LegacyAppSettingsV1> for AppSettings {
    fn from(l: LegacyAppSettingsV1) -> Self {
        Self {
            autostart: l.autostart,
            start_minimized: l.start_minimized,
            killswitch_enabled: l.killswitch_enabled,
            notifications_enabled: l.notifications_enabled,
            auto_connect: l.auto_connect,
            preferred_server_id: l.preferred_server_id,
            preferred_server_country: None,
            split_tunneling_enabled: l.split_tunneling_enabled,
            split_tunnel_apps: l.split_tunnel_apps,
            custom_dns: l.custom_dns,
            protocol: l.protocol,
            local_network_sharing: l.local_network_sharing,
            wireguard_port: l.wireguard_port,
            wireguard_mtu: l.wireguard_mtu,
            stealth_mode: l.stealth_mode,
            quantum_protection: l.quantum_protection,
            dns_filtering: false,
            crash_reports_enabled: false,
            file_logging_enabled: true,
            lockdown_mode: l.lockdown_mode,
            multi_hop_enabled: false,
            multi_hop_entry_node_id: None,
            multi_hop_exit_node_id: None,
        }
    }
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            autostart: false,
            start_minimized: false,
            killswitch_enabled: true, // always-on protection
            notifications_enabled: false,
            auto_connect: false,
            preferred_server_id: None,
            preferred_server_country: None,
            split_tunneling_enabled: false,
            split_tunnel_apps: Vec::new(),
            custom_dns: None,
            protocol: Protocol::default(),
            local_network_sharing: false,
            wireguard_port: default_wireguard_port(),
            wireguard_mtu: 0,
            stealth_mode: false,          // premium — off by default
            quantum_protection: true,     // post-quantum on by default
            dns_filtering: false,         // BirdoShield — opt-in (D18)
            crash_reports_enabled: false, // retired — see the field
            file_logging_enabled: true,   // on-device log — see the field (MR-808)
            // LOCKDOWN mode. ON by default where it is REAL (Windows), OFF
            // elsewhere — on macOS and Linux `is_lockdown_mode()` returns a
            // hard-coded `false` (killswitch.rs), so this flag does nothing
            // there and defaulting it `true` would make the stored settings,
            // and the UI reading them, claim semantics that do not exist.
            //
            // Note the distinction: macOS/Linux DO now hold a steady-state
            // block for the whole Connected session whenever the kill switch
            // is enabled (killswitch::holds_block_while_connected — the
            // P1-ks-reactive-detection-window fix), so a silent tunnel death
            // fails closed. What they do NOT have is lockdown's
            // keep-blocked-after-give-up semantics, which is what this flag
            // governs: on Unix the give-up/offline-cap branches still release
            // the block so a dead session cannot strand the machine.
            #[cfg(target_os = "windows")]
            lockdown_mode: true,
            #[cfg(not(target_os = "windows"))]
            lockdown_mode: false,
            multi_hop_enabled: false,
            multi_hop_entry_node_id: None,
            multi_hop_exit_node_id: None,
        }
    }
}

fn default_wireguard_port() -> String {
    "auto".to_string()
}

fn default_true() -> bool {
    true
}

/// `skip_serializing_if` predicate for default-false preferences whose key
/// must stay OUT of the signed JSON while unset (see `dns_filtering`).
fn is_false(v: &bool) -> bool {
    !*v
}

/// The same, for a default-true preference (`file_logging_enabled`).
fn is_true(v: &bool) -> bool {
    *v
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    #[default]
    Wireguard,
}

fn get_settings_path(app: &AppHandle) -> Result<PathBuf, String> {
    Ok(app
        .path()
        .app_config_dir()
        .map_err(|e| format!("Failed to get config dir: {}", e))?
        .join("settings.json"))
}

/// Get or generate the key used to sign `settings.json` on macOS and Linux.
/// (Windows: `protected_key`, MR-1721.)
///
/// The OS credential store is tried FIRST, so existing installs keep the key
/// (and therefore the signature) they already have.
///
/// It then FALLS BACK to a 0600 file beside settings.json, which macOS needs:
/// every VPN operation requires euid 0 (`is_elevated()`), but keyring's
/// apple-native backend addresses the keychain of the EFFECTIVE user, and root's
/// login keychain is normally absent or locked with no Aqua session to unlock
/// it. `get_password()` therefore failed on essentially every load, and the
/// caller turned that failure into `Ok(AppSettings::default())` — so the user's
/// custom DNS, MTU, port, local-network-sharing and kill-switch preference were
/// silently discarded on EVERY launch, and the next save wrote those defaults
/// over settings.json permanently. It also produced the stream of "HMAC key
/// unavailable" errors in Console.
///
/// This key only has to make local tampering DETECTABLE. On macOS and Linux it
/// is not a secret from root, and settings.json already lives in the same
/// root-owned directory (every VPN operation runs as root there), so a sibling
/// 0600 file is exactly as strong as the keychain was pretending to be. That
/// is NOT true on Windows, where the client runs elevated but settings.json is
/// in the user's own %APPDATA% (MR-1721): there the key is kept out of the
/// user's reach altogether, see `protected_key`.
/// P1-dk-hmac-key-source-drift: the key source used to be keystore-first with
/// a silent (debug-logged) fallback that MINTED a fresh key file whenever the
/// store was merely unreachable — a locked GNOME Secret Service at login, or
/// root on macOS. Settings signed with the store's key then failed
/// verification against the freshly minted file key, and the "tampering" path
/// reset every preference to defaults (including `multi_hop_enabled`,
/// `lockdown_mode` and `killswitch_enabled`) permanently. The rework:
/// - loads verify against EVERY readable key (both sources) and never mint;
/// - the winning key is mirrored into BOTH sources so they converge and a
///   later outage of either source can no longer strand the signature;
/// - fallbacks log at warn/error, not debug.
#[cfg(not(windows))]
fn get_hmac_key(settings_path: &Path) -> Result<Vec<u8>, String> {
    // Deterministic order: credential store first (existing installs keep the
    // key — and therefore the signature — they already have), then the sibling
    // key file (an install that has been signing with the file key stays on
    // it, even once the store becomes writable again).
    match read_keystore_key() {
        Ok(Some(key)) => {
            sync_hmac_key_sources(settings_path, &key);
            return Ok(key);
        }
        Ok(None) => {} // store reachable, no key stored — check the file
        Err(e) => {
            tracing::warn!(
                "Credential store unavailable for the settings HMAC key ({}); using the key file",
                e
            );
        }
    }
    if let Some(key) = read_file_key(settings_path) {
        sync_hmac_key_sources(settings_path, &key);
        return Ok(key);
    }

    // Neither source holds a key — first run. Mint one and persist it to BOTH
    // sources. The file write is the hard requirement (it is the source that
    // is always reachable); the store mirror is best-effort.
    let key: [u8; 32] = rand::random();
    write_key_file(settings_path, &key)?;
    sync_hmac_key_sources(settings_path, &key);
    tracing::info!("Generated new settings HMAC key");
    Ok(key.to_vec())
}

/// Read the settings HMAC key from the OS credential store, WITHOUT ever
/// creating one. `Ok(None)` means the store answered "no such entry";
/// `Err` means the store could not answer (locked, no session, absent) — which
/// is indistinguishable from "temporarily locked", so callers must never treat
/// it as proof that no key exists.
fn read_keystore_key() -> Result<Option<Vec<u8>>, String> {
    let entry = Entry::new(SETTINGS_HMAC_SERVICE, SETTINGS_HMAC_KEY_NAME)
        .map_err(|e| format!("credential store: {}", e))?;
    match entry.get_password() {
        Ok(key_hex) => hex::decode(&key_hex)
            .map(Some)
            .map_err(|e| format!("corrupted HMAC key in the credential store: {}", e)),
        Err(keyring::Error::NoEntry) => Ok(None),
        Err(e) => Err(format!("credential store: {}", e)),
    }
}

/// Read the sibling 0600 key file, WITHOUT ever creating one. `None` means
/// absent, empty, unreadable or non-hex.
#[cfg(not(windows))]
fn read_file_key(settings_path: &Path) -> Option<Vec<u8>> {
    match read_key_file(settings_path) {
        KeyFile::Key(key) => Some(key),
        KeyFile::Missing | KeyFile::Unreadable => None,
    }
}

/// What a key file holds right now: the one beside settings.json, or on
/// Windows the admin-only one (`protected_key`).
#[derive(Debug, Clone, PartialEq)]
enum KeyFile {
    Key(Vec<u8>),
    /// No file, or one that is not a key (empty, not hex): no key to find.
    Missing,
    /// There, and unreadable right now (a scanner holding it, permissions):
    /// the key may well be in it.
    Unreadable,
}

/// The key file beside settings.json: the key source on macOS and Linux, and
/// on Windows a pre-MR-1721 one, read only to migrate (`protected_key`).
fn legacy_key_path(settings_path: &Path) -> PathBuf {
    settings_path.with_file_name("settings_hmac.key")
}

fn read_key_file(settings_path: &Path) -> KeyFile {
    read_key_at(&legacy_key_path(settings_path))
}

fn read_key_at(key_path: &Path) -> KeyFile {
    let existing = match fs::read_to_string(key_path) {
        Ok(existing) => existing,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return KeyFile::Missing,
        Err(e) => {
            tracing::warn!("Settings HMAC key file unreadable ({}); not using it", e);
            return KeyFile::Unreadable;
        }
    };
    let trimmed = existing.trim();
    if trimmed.is_empty() {
        return KeyFile::Missing;
    }
    match hex::decode(trimmed) {
        Ok(key) => KeyFile::Key(key),
        Err(e) => {
            tracing::warn!("Corrupted settings HMAC key file ({}); ignoring it", e);
            KeyFile::Missing
        }
    }
}

/// Write the 0600 HMAC key file that sits beside settings.json.
///
/// MR-2089: through [`write_atomically`], as settings.json itself is: a
/// staging file created new (O_EXCL|O_NOFOLLOW) and 0600 from the start, then
/// renamed over the key, in a config folder that must be ours alone. It used
/// to be `fs::write` by path and then a chmod, so root wrote THROUGH a link
/// planted at the name, and the key was readable by everyone until the chmod.
#[cfg(not(windows))]
fn write_key_file(settings_path: &Path, key: &[u8]) -> Result<(), String> {
    write_atomically(&legacy_key_path(settings_path), &hex::encode(key))
        .map_err(|e| format!("Failed to write HMAC key file: {}", e))
}

/// Mirror the canonical key into both sources (best-effort) so a transient
/// outage of either one can never strand the settings signature again. This
/// key only makes local tampering DETECTABLE (see `get_hmac_key`'s history) —
/// duplicating it into the sibling 0600 file does not widen access beyond
/// what settings.json itself already has. macOS and Linux only: on Windows
/// both sources are readable by the user's unelevated processes, and the
/// key must never be written to either (MR-1721).
#[cfg(not(windows))]
fn sync_hmac_key_sources(settings_path: &Path, key: &[u8]) {
    let key_hex = hex::encode(key);

    if let Ok(entry) = Entry::new(SETTINGS_HMAC_SERVICE, SETTINGS_HMAC_KEY_NAME) {
        let already = matches!(entry.get_password(), Ok(existing) if existing == key_hex);
        if !already && entry.set_password(&key_hex).is_err() {
            // Expected wherever the store is unwritable (root on macOS); the
            // key file below is the source that keeps working there.
            tracing::debug!("Could not mirror the settings HMAC key into the credential store");
        }
    }

    let key_path = legacy_key_path(settings_path);
    let already = fs::read_to_string(&key_path)
        .map(|s| s.trim() == key_hex)
        .unwrap_or(false);
    if !already {
        if let Err(e) = write_key_file(settings_path, key) {
            tracing::warn!(
                "Could not mirror the settings HMAC key into the key file: {}",
                e
            );
        }
    }
}

/// Compute HMAC-SHA256 over serialized settings JSON
fn compute_hmac(settings_json: &str, key: &[u8]) -> Result<String, String> {
    let mut mac = HmacSha256::new_from_slice(key).map_err(|e| format!("HMAC key error: {}", e))?;
    mac.update(settings_json.as_bytes());
    Ok(hex::encode(mac.finalize().into_bytes()))
}

/// Verify HMAC of settings using constant-time comparison
/// PROD-HARDENING: Use hmac::Mac::verify() for timing-safe comparison
/// instead of plain string equality which leaks information via timing.
fn verify_hmac(settings_json: &str, expected_hmac: &str, key: &[u8]) -> bool {
    let Ok(expected_bytes) = hex::decode(expected_hmac) else {
        return false;
    };
    let Ok(mut mac) = HmacSha256::new_from_slice(key) else {
        return false;
    };
    mac.update(settings_json.as_bytes());
    mac.verify_slice(&expected_bytes).is_ok()
}

/// How many MACs [`MacLedger`] remembers: a file older than this many saves
/// is no longer recognised as written over (and is applied, as before
/// MR-2004). Each is 65 bytes, so the ledger stays under 17 KB.
#[cfg_attr(not(windows), allow(dead_code))]
const MAC_LEDGER_LEN: usize = 256;

/// MR-2004: the MACs settings.json has held, oldest first. The last one is
/// what it holds now; every earlier one was written over by this app, so a
/// file that carries one of those is an older file put back: a replay.
///
/// A MAC the ledger does not know is not refused. That is a file from before
/// the ledger (the first start of this build), from an older build after a
/// downgrade, or one whose write landed while recording it did not (a crash
/// in between): each only this app could have signed, and each is then
/// recorded as what the file holds. So a crash can only ever let one replay
/// through, never refuse the user's own file. Only an earlier, SUPERSEDED
/// MAC is refused. Kept on Windows only (see the module doc); the type is
/// tested on every host.
///
/// What that costs: a MAC the ledger never saw includes every file signed
/// before the ledger existed (by a build before 1.4.49) and every file more
/// than [`MAC_LEDGER_LEN`] saves old. A same-user process that kept such a
/// copy can put it back and have it applied ONCE; it is recorded then, and
/// refused if put back after the next save. So the guarantee is for files
/// written by 1.4.49 and later, within the last [`MAC_LEDGER_LEN`] saves.
/// Refusing unknown MACs instead would refuse the user's own file after a
/// crash, a downgrade or the upgrade itself.
#[derive(Debug, Default, PartialEq)]
#[cfg_attr(not(windows), allow(dead_code))]
struct MacLedger(Vec<String>);

#[cfg_attr(not(windows), allow(dead_code))]
impl MacLedger {
    /// The ledger as stored: one MAC per line. Anything else is dropped.
    fn parse(text: &str) -> Self {
        Self(text.lines().filter_map(normalized_mac).collect())
    }

    fn render(&self) -> String {
        self.0.iter().map(|mac| format!("{mac}\n")).collect()
    }

    /// Whether `mac` is one the file held before and was written over since.
    fn superseded(&self, mac: &str) -> bool {
        let Some(mac) = normalized_mac(mac) else {
            return false;
        };
        self.0.last() != Some(&mac) && self.0.contains(&mac)
    }

    /// The file holds `mac` now. Answers whether the ledger changed.
    fn holds(&mut self, mac: &str) -> bool {
        let Some(mac) = normalized_mac(mac) else {
            return false;
        };
        if self.0.last() == Some(&mac) {
            return false;
        }
        self.0.retain(|m| *m != mac);
        self.0.push(mac);
        let excess = self.0.len().saturating_sub(MAC_LEDGER_LEN);
        self.0.drain(..excess);
        true
    }
}

/// A MAC as the ledger keeps it: 64 hex digits, lower-cased. `verify_hmac`
/// accepts either case, so the ledger must not tell them apart: an older
/// file with its MAC upper-cased is the same file.
#[cfg_attr(not(windows), allow(dead_code))]
fn normalized_mac(mac: &str) -> Option<String> {
    let mac = mac.trim();
    (mac.len() == 64 && mac.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| mac.to_ascii_lowercase())
}

/// Normalize settings loaded from disk to enforce non-negotiable invariants.
///
/// The kill switch defaults ON (via the `default_true` serde default when the
/// field is absent) but is user-toggleable, so a persisted `false` is honored
/// here — unlike before, when it was force-reset to `true`. Kept as the single
/// choke-point for both the signed and legacy load paths so any future
/// invariants stay in lock-step and remain unit-testable without a Tauri
/// `AppHandle`/filesystem.
fn normalize_loaded_settings(mut settings: AppSettings) -> AppSettings {
    migrate_wireguard_port(&mut settings);
    retire_crash_choice(&mut settings);
    settings
}

/// Clear the retired crash-report choice ([`AppSettings::crash_reports_enabled`]).
/// [`verify_signed`] saves a file that had it on once more, without the key.
fn retire_crash_choice(settings: &mut AppSettings) {
    settings.crash_reports_enabled = false;
}

/// WIN-FIX-3: the relays accept WireGuard on UDP 51820 only (vpn-a3, all
/// ten: no DNAT, nothing on a public 53). The "53" preset and the custom port
/// that earlier builds offered failed the handshake on every relay, so a
/// saved value of either becomes "auto" — the same rule as Android.
///
/// MR-920 removed the port choice, so a saved "51820" becomes "auto" too.
/// Nothing in the app can clear it any more, and it would keep overriding the
/// port in the server's endpoint ([`crate::commands::vpn::dialable_wireguard_port`])
/// on every connect, for good. Returns whether it changed anything, so a
/// signed file is re-saved once.
fn migrate_wireguard_port(settings: &mut AppSettings) -> bool {
    if settings.wireguard_port == "auto" {
        return false;
    }
    settings.wireguard_port = default_wireguard_port();
    true
}

/// The saved settings, for the UI ([`settings_for_the_ui`]). Rust code may
/// not call it: clippy.toml lists it in `disallowed-methods`.
#[tauri::command]
pub async fn get_settings(app: AppHandle) -> Result<AppSettings, IpcError> {
    off_the_runtime(move || settings_for_the_ui(load_settings(&app))).await
}

/// What `get_settings` answers for a load. Round 5 of the review of #222
/// (N2): a file that cannot be verified right now answers
/// `settings_unverified`, not the defaults this session runs on
/// ([`Loaded::Unverified`]). Hydrated into the UI, those defaults replaced
/// every preference the screen held, and once the file could be verified
/// again the next whole-object save (the preferred-server mirror makes one
/// with no user action) wrote them over the user's file. The UI keeps what it
/// has instead. A quarantined file's defaults are what is saved now, so they
/// are answered.
///
/// `get_settings` is the UI's read ONLY. Rust code reads through
/// [`load_settings_sync`] / [`load_settings_off_runtime`]
/// ([`settings_for_rust`]), which give those defaults. Round 5 wrote "Rust's
/// own callers still get the defaults" here while four of them called
/// `get_settings`: every connect then ran with post-quantum and Windows
/// lockdown OFF, and the tray's Quick Connect failed (round 6). Clippy now
/// refuses any such call (clippy.toml).
fn settings_for_the_ui(loaded: Result<Loaded, LoadError>) -> Result<AppSettings, IpcError> {
    verified(loaded?)
}

/// Run a settings command's synchronous work on the blocking pool.
///
/// P1-dk-blocking-io-on-async-runtime: these are async IPC commands, and a
/// load or a save reads and writes settings.json, reads the signing key from
/// the OS credential store (a Secret Service prompt on Linux can wait on the
/// user; Windows Credential Manager calls are RPCs) and, for autostart, runs
/// `schtasks`. Done inline, each parked a runtime worker for as long as that
/// took — the same workers the status choke point, the reconnect loop and
/// every other command need. `biometric.rs` moved its keystore calls the same
/// way.
///
/// The commands answer an `IpcError` (whose message is always redacted), so
/// a refusal can carry its own code: `settings_unverified`.
async fn off_the_runtime<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, IpcError> + Send + 'static,
) -> Result<T, IpcError> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|e| IpcError::unknown(format!("Settings task failed: {e}")))?
}

/// Synchronous settings loader shared by the `get_settings` command and Rust
/// callers that need settings before the frontend is up (e.g. main.rs setup
/// honoring `start_minimized`).
pub fn load_settings_sync(app: &AppHandle) -> Result<AppSettings, String> {
    settings_for_rust(load_settings(app))
}

/// What Rust code reads for a load: the settings in force, which for a file
/// that cannot be verified right now are the defaults this session runs on;
/// an error only when there are none (an unreadable file).
fn settings_for_rust(loaded: Result<Loaded, LoadError>) -> Result<AppSettings, String> {
    loaded.map(Loaded::settings).map_err(String::from)
}

/// [`load_settings_sync`] on the blocking pool, for async Rust callers such as
/// the kill switch's `arm` (review of #222): the load is file and
/// credential-store I/O, and must not park a runtime worker.
pub(crate) async fn load_settings_off_runtime(app: &AppHandle) -> Result<AppSettings, String> {
    let app = app.clone();
    tokio::task::spawn_blocking(move || load_settings_sync(&app))
        .await
        .map_err(|e| format!("Settings task failed: {e}"))?
}

/// [`load_settings_off_runtime`] for the connect path (`vpn::apply_vpn_settings`),
/// saying whether the settings are the file's own: `false` for the stand-in
/// defaults of a file that cannot be verified right now
/// ([`Loaded::Unverified`]). AUD-DOC-18 (review of #446): those defaults are
/// no snapshot of the user's settings (`vpn::settings_in_force`), so a
/// reapply whose rebuild read them is reported, never Applied.
pub(crate) async fn load_session_settings_off_runtime(
    app: &AppHandle,
) -> Result<(AppSettings, bool), String> {
    let app = app.clone();
    tokio::task::spawn_blocking(move || session_settings(load_settings(&app)))
        .await
        .map_err(|e| format!("Settings task failed: {e}"))?
}

/// What [`load_session_settings_off_runtime`] answers for a load.
fn session_settings(loaded: Result<Loaded, LoadError>) -> Result<(AppSettings, bool), String> {
    let loaded = loaded?;
    let own = !matches!(loaded, Loaded::Unverified(_) | Loaded::AdminOwned(_));
    Ok((loaded.settings(), own))
}

/// The settings a live reapply applies (`vpn::reapply_vpn_settings`):
/// [`load_settings_off_runtime`]'s load, but a file that cannot be verified
/// right now is refused (`settings_unverified`).
///
/// AUD-DOC-18: Rust's other reads run on such a file's stand-in defaults
/// ([`settings_for_rust`]), and the reapply rebuilt a healthy session on them
/// and reported it Applied. There is no change in such a file to apply: the
/// session stays as it is, and the UI offers Retry, as for a file that
/// cannot be read (MR-1943).
pub(crate) async fn load_settings_to_reapply(app: &AppHandle) -> Result<AppSettings, IpcError> {
    let app = app.clone();
    off_the_runtime(move || settings_to_reapply(load_settings(&app))).await
}

/// What [`load_settings_to_reapply`] answers for a load.
fn settings_to_reapply(loaded: Result<Loaded, LoadError>) -> Result<AppSettings, IpcError> {
    verified(loaded?)
}

/// [`load_settings_sync`] for `setup()` in `main.rs`, saying whether the
/// settings' on-device log switch is the user's own (MR-808): `false` for the
/// defaults served while the file cannot be verified, and for no settings at
/// all. Most choices are fine on those defaults for a session; the log is
/// not, because its default is ON ([`file_logging_for_session`]). A
/// quarantine is [`after_quarantine`].
pub fn load_startup_settings(app: &AppHandle) -> (Option<AppSettings>, bool) {
    match load_settings(app) {
        Ok(Loaded::Saved(settings)) => (Some(settings), true),
        Ok(Loaded::Unverified(settings) | Loaded::AdminOwned(settings)) => (Some(settings), false),
        Ok(Loaded::Quarantined(defaults)) => {
            let (settings, own) = after_quarantine(defaults, crate::utils::file_log::saved());
            // `quarantine` has saved this already if the bytes the load read
            // said "off"; this also covers an "off" only the read at launch
            // found.
            if !settings.file_logging_enabled {
                if let Err(e) = save_settings_inner(app, &settings) {
                    tracing::warn!("Could not keep the log switched off after the reset: {}", e);
                }
            }
            (Some(settings), own)
        }
        Err(e) => {
            tracing::warn!("Settings could not be loaded at start-up: {}", e);
            (None, false)
        }
    }
}

/// What a quarantine keeps of the on-device log switch (MR-808), at start-up
/// and in the middle of a session ([`quarantine`], MR-1956).
///
/// A quarantine (no key verifies settings.json, for good) resets every setting
/// to its default, and the log's default is ON: a lost signing key used to
/// switch a user's log back on. So the set-aside file's own "off", read before
/// the load set it aside (`file_log::read_saved_choice` at launch, and the
/// bytes the load itself read for [`quarantine`]), is kept, and the caller
/// saves it with the defaults. It cannot be verified, but an "off" can
/// only mean less is written. Every other setting keeps the quarantine's
/// default. A file whose choice could not be read leaves the session off
/// (`false`), like an unverified load; one that said on, or had no key, is the
/// default anyway.
fn after_quarantine(
    mut defaults: AppSettings,
    saved: crate::utils::file_log::SavedChoice,
) -> (AppSettings, bool) {
    use crate::utils::file_log::SavedChoice;
    match saved {
        SavedChoice::Off => {
            defaults.file_logging_enabled = false;
            (defaults, true)
        }
        SavedChoice::On => (defaults, true),
        SavedChoice::Unknown => (defaults, false),
    }
}

/// Whether this session keeps the on-device log (MR-808): the saved choice
/// when there is one that could be verified, and OFF otherwise. A user who
/// switched the log off must never have it switched back on for a session
/// because their signing key was briefly unreadable.
pub fn file_logging_for_session(settings: Option<&AppSettings>, verified: bool) -> bool {
    verified && settings.is_some_and(|s| s.file_logging_enabled)
}

/// Why a load produced no settings at all.
#[derive(Debug, PartialEq)]
enum LoadError {
    /// The file is there and could not be read: a scanner or a backup agent
    /// holding it open, permissions. What it holds is unknown, and may well
    /// be the user's settings.
    Unreadable(String),
    /// The file was read and is not settings in any format this build knows.
    Unparseable(String),
    /// Anything else (no config directory, a serializer failure).
    Other(String),
}

/// What a failed read of settings.json means. Bytes that are not UTF-8 are
/// a file that does not parse — nothing a save could lose, and saving is the
/// way out of it — not one that could not be read (round 3 of the review of
/// #222: mapped to Unreadable, such a file could never be saved again, and no
/// reset was offered). Every other read error is Unreadable.
fn read_error(e: std::io::Error) -> LoadError {
    if e.kind() == std::io::ErrorKind::InvalidData {
        LoadError::Unparseable(format!("Failed to parse settings (not UTF-8): {}", e))
    } else {
        LoadError::Unreadable(format!("Failed to read settings: {}", e))
    }
}

impl std::fmt::Display for LoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LoadError::Unreadable(e) | LoadError::Unparseable(e) | LoadError::Other(e) => {
                f.write_str(e)
            }
        }
    }
}

impl From<LoadError> for String {
    fn from(error: LoadError) -> Self {
        error.to_string()
    }
}

impl From<LoadError> for IpcError {
    fn from(error: LoadError) -> Self {
        IpcError::unknown(error.to_string())
    }
}

/// What a load found (WIN3-010).
enum Loaded {
    /// What is saved: the verified file — or the defaults where there is no
    /// file to lose (none yet).
    Saved(AppSettings),
    /// Defaults served for this session because the file could not be
    /// verified right now (its signing key is unreadable). The file is left
    /// as it is, and nothing may be saved from these: that would replace
    /// every real preference with its default.
    Unverified(AppSettings),
    /// The file was verified by no key, for good, and THIS load quarantined
    /// it ([`no_verifying_key`]): the defaults are what is saved now, and a
    /// save may go ahead. Kept apart from `Saved` so a reset whose re-check
    /// did the quarantine reports a reset (round 4 of the review of #222).
    Quarantined(AppSettings),
    /// Defaults served for this session because the settings are root's and
    /// this start is not root ([`kept_by_root`]). Nothing can be saved here,
    /// and there is nothing to reset: the next start as root reads its file as
    /// before.
    AdminOwned(AppSettings),
}

impl Loaded {
    fn settings(self) -> AppSettings {
        match self {
            Loaded::Saved(settings)
            | Loaded::Unverified(settings)
            | Loaded::Quarantined(settings)
            | Loaded::AdminOwned(settings) => settings,
        }
    }
}

/// [`load_settings_sync`], saying whether the settings may be saved back.
///
/// The whole load holds [`SETTINGS_WRITE`] (WIN3-010): the migrations below
/// save what they read, and a save that landed between their read and their
/// write was lost.
fn load_settings(app: &AppHandle) -> Result<Loaded, LoadError> {
    let _write = SETTINGS_WRITE.lock();
    let path = get_settings_path(app).map_err(LoadError::Other)?;
    let loaded = load_at(&path, &OsKeys::new(&path));
    if let Some(always_on) = saved_always_on(&loaded) {
        crate::commands::killswitch::always_on_chosen(always_on);
    }
    loaded
}

/// The always-on choice that is saved, for a give-up
/// (`killswitch::holds_after_give_up`): the file's own, or that of the
/// defaults that took the place of a file set aside. `None` for a file that
/// is root's, or cannot be read or verified right now: nobody chose its
/// stand-in defaults.
fn saved_always_on(loaded: &Result<Loaded, LoadError>) -> Option<bool> {
    match loaded {
        Ok(Loaded::Saved(settings) | Loaded::Quarantined(settings)) => Some(settings.lockdown_mode),
        Ok(Loaded::Unverified(_) | Loaded::AdminOwned(_)) | Err(_) => None,
    }
}

/// The keys a load may verify settings.json with, and what they allow.
#[derive(Debug, PartialEq)]
struct VerifyingKeys {
    keys: Vec<Vec<u8>>,
    /// Windows (MR-1721): `keys` come from the pre-MR-1721 sources — the
    /// credential store and settings_hmac.key beside the file — which any
    /// process of the user can read and write. A file they verify is adopted
    /// once ([`adopt_legacy`]) and they are retired.
    legacy: bool,
    /// A key that could verify the file may exist and be unreadable right now
    /// ([`key_may_still_exist`]).
    key_may_still_exist: bool,
    /// An unsigned file (from before FIX-1-7) may be adopted and signed.
    accepts_unsigned: bool,
}

/// What [`load_at`] verifies with on Windows, given this account's
/// admin-only key (`protected`) and, only while there is none AND this is the
/// first start after the installer upgraded a pre-MR-1721 install
/// (`upgrade_window`, R1: `protected_dir::legacy_upgrade_window`), the
/// pre-MR-1721 sources (`legacy`: their keys, and whether one may be
/// unreadable right now). See `protected_key`.
///
/// Pure and free of `cfg` so the rule is tested on every host.
#[cfg_attr(not(windows), allow(dead_code))]
fn windows_verifying_keys(
    protected: KeyFile,
    upgrade_window: bool,
    legacy: impl FnOnce() -> (Vec<Vec<u8>>, bool),
) -> VerifyingKeys {
    match protected {
        // The admin-only key is the only one that counts, for good: what the
        // old sources sign, and an unsigned file, are tampering now.
        KeyFile::Key(key) => VerifyingKeys {
            keys: vec![key],
            legacy: false,
            key_may_still_exist: false,
            accepts_unsigned: false,
        },
        // There, and unreadable now: the file is left alone (Unverified).
        KeyFile::Unreadable => VerifyingKeys {
            keys: Vec::new(),
            legacy: false,
            key_may_still_exist: true,
            accepts_unsigned: false,
        },
        // None yet for this account, on the first start after an upgrade: the
        // one migration.
        KeyFile::Missing if upgrade_window => {
            let (keys, key_may_still_exist) = legacy();
            VerifyingKeys {
                keys,
                legacy: true,
                key_may_still_exist,
                accepts_unsigned: true,
            }
        }
        // None yet, and no upgrade: a fresh install, a new Windows account,
        // or a key that was deleted. Nothing in the user's reach is trusted —
        // the old sources are not even read, and a settings.json there
        // (signed or not) is quarantined to the secure defaults.
        KeyFile::Missing => VerifyingKeys {
            keys: Vec::new(),
            legacy: false,
            key_may_still_exist: false,
            accepts_unsigned: false,
        },
    }
}

/// The keys the credential store and the key file beside settings.json hold
/// right now, WITHOUT minting one, and whether one of them may exist and be
/// unreadable.
///
/// P1-dk-hmac-key-source-drift: minting during load is what used to turn a
/// transient credential-store outage into a permanent signature mismatch. A
/// signature made by EITHER source's key is accepted, and (macOS, Linux) the
/// winning key is then mirrored into both sources so they converge.
fn legacy_sources(settings_path: &Path) -> (Vec<Vec<u8>>, bool) {
    let keystore = read_keystore_key();
    let key_file = read_key_file(settings_path);
    let key_may_still_exist = key_may_still_exist(&keystore, &key_file);
    let mut candidates: Vec<Vec<u8>> = Vec::new();
    match keystore {
        Ok(Some(key)) => candidates.push(key),
        Ok(None) => {}
        Err(e) => tracing::warn!(
            "Credential store unavailable while verifying settings ({}); trying the key file",
            e
        ),
    }
    if let KeyFile::Key(key) = key_file {
        if !candidates.contains(&key) {
            candidates.push(key);
        }
    }
    (candidates, key_may_still_exist)
}

/// Where a load gets the keys to verify settings.json with, and a save the
/// key to sign it with: the OS's in the app ([`OsKeys`]), a test's own in
/// the tests.
trait SettingsKeys {
    /// Every key a load may verify with, never minting one.
    fn verifying(&self) -> VerifyingKeys;
    /// The signature a save writes, minting the key if there is none.
    fn sign(&self, json: &str) -> Result<String, String>;
    /// A load verified the file with `key`, not a legacy one: keep the
    /// sources in step (macOS, Linux).
    fn verified_with(&self, key: &[u8]);
    /// The file was re-signed with the admin-only key: delete the
    /// pre-MR-1721 sources (Windows).
    fn retire_legacy(&self);
    /// The re-sign that `sign` minted the admin-only key for failed: take
    /// the key back, so the next load can still migrate (Windows).
    fn undo_mint(&self);
    /// MR-2004: whether `mac` is one settings.json held before and was
    /// written over since ([`MacLedger::superseded`]): an older file put back.
    /// Never, where no ledger is kept (macOS, Linux).
    fn superseded(&self, _mac: &str) -> bool {
        false
    }
    /// MR-2004: settings.json holds the file signed `mac` now (just written,
    /// or verified and not superseded).
    fn now_holds(&self, _mac: &str) {}
}

/// The OS's key sources for the settings file at `settings_path`.
struct OsKeys<'a> {
    settings_path: &'a Path,
}

impl<'a> OsKeys<'a> {
    fn new(settings_path: &'a Path) -> Self {
        Self { settings_path }
    }

    fn signing_key(&self) -> Result<Vec<u8>, String> {
        #[cfg(windows)]
        {
            match protected_key::read() {
                KeyFile::Key(key) => Ok(key),
                KeyFile::Missing => protected_key::mint(),
                KeyFile::Unreadable => {
                    Err("the settings signing key cannot be read right now".to_string())
                }
            }
        }
        #[cfg(not(windows))]
        {
            get_hmac_key(self.settings_path)
        }
    }
}

impl SettingsKeys for OsKeys<'_> {
    fn verifying(&self) -> VerifyingKeys {
        #[cfg(windows)]
        {
            windows_verifying_keys(
                protected_key::read(),
                crate::utils::protected_dir::legacy_upgrade_window(),
                || legacy_sources(self.settings_path),
            )
        }
        #[cfg(not(windows))]
        {
            let (keys, key_may_still_exist) = legacy_sources(self.settings_path);
            VerifyingKeys {
                keys,
                legacy: false,
                key_may_still_exist,
                accepts_unsigned: true,
            }
        }
    }

    fn sign(&self, json: &str) -> Result<String, String> {
        compute_hmac(json, &self.signing_key()?)
    }

    fn verified_with(&self, _key: &[u8]) {
        #[cfg(not(windows))]
        sync_hmac_key_sources(self.settings_path, _key);
    }

    fn retire_legacy(&self) {
        #[cfg(windows)]
        protected_key::retire_legacy_sources(self.settings_path);
    }

    fn undo_mint(&self) {
        #[cfg(windows)]
        protected_key::forget();
    }

    fn superseded(&self, _mac: &str) -> bool {
        #[cfg(windows)]
        {
            protected_key::ledger().is_ok_and(|ledger| ledger.superseded(_mac))
        }
        #[cfg(not(windows))]
        {
            false
        }
    }

    fn now_holds(&self, _mac: &str) {
        #[cfg(windows)]
        protected_key::record_held(_mac);
    }
}

/// MR-1721: the settings key on Windows.
///
/// THE FINDING. The elevated client applies settings.json — kill switch,
/// lockdown, DNS, split tunnel — and settings.json is in %APPDATA%, which
/// every process of the user can write without elevation. The key that
/// signed it sat beside it (settings_hmac.key) and in the user's Credential
/// Manager vault, and a medium-integrity process reads both as easily as the
/// file, so it could re-sign settings.json with the kill switch off. (The
/// key's doc called that folder "root-owned", which is true on macOS and
/// Linux only.) An unsigned file was adopted as a pre-FIX-1-7 one, too.
///
/// THE KEY now lives in the admin-only `%ProgramData%\BirdoVPN`
/// (`utils::protected_dir`), one per Windows account
/// (`settings-hmac-<SID>.key`), and is never written anywhere else.
///
/// MIGRATION. While this account has no admin-only key, and only on the first
/// start after the installer upgraded a pre-MR-1721 install (R1: its HKLM
/// marker, `protected_dir::legacy_upgrade_window`; a fresh install, a new
/// account or a deleted key never gets this), the two old sources
/// are read, once: a file they verify, or an unsigned one, is adopted and
/// re-signed with a FRESH admin-only key ([`adopt_legacy`]), and only then
/// are the old sources deleted. The old key is never carried over, so
/// whoever read it before keeps nothing. Once the admin-only key exists
/// (which an unelevated process can neither read, delete nor replace), the
/// old sources are never consulted again: a settings.json they sign, or an
/// unsigned one, verifies against nothing and is quarantined, and the
/// session runs on the secure defaults (MR-1943). What the migration adopts
/// is what the pre-MR-1721 build was already applying; the window is the
/// time from the upgrade to its first elevated start.
#[cfg(windows)]
mod protected_key {
    use super::{
        legacy_key_path, read_key_at, KeyFile, SETTINGS_HMAC_KEY_NAME, SETTINGS_HMAC_SERVICE,
    };
    use std::path::{Path, PathBuf};

    fn path() -> Result<PathBuf, String> {
        let dir = crate::utils::protected_dir::ensure()
            .map_err(|e| format!("admin-only state directory: {e}"))?;
        let user = crate::utils::protected_dir::current_user_sid()
            .map_err(|e| format!("account SID: {e}"))?;
        Ok(dir.join(format!("settings-hmac-{user}.key")))
    }

    /// This account's key: there, absent (never made), or unreadable now.
    pub(super) fn read() -> KeyFile {
        match path() {
            Ok(path) => read_key_at(&path),
            Err(e) => {
                tracing::warn!("The settings signing key is out of reach ({})", e);
                KeyFile::Unreadable
            }
        }
    }

    /// Make this account's key. One that is already there is used instead;
    /// one that is there and not a key (a write torn by a crash: nobody else
    /// can write here) is replaced.
    pub(super) fn mint() -> Result<Vec<u8>, String> {
        use std::io::Write;
        let path = path()?;
        let key: [u8; 32] = rand::random();
        let file = match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                if let KeyFile::Key(existing) = read_key_at(&path) {
                    return Ok(existing);
                }
                std::fs::OpenOptions::new()
                    .write(true)
                    .truncate(true)
                    .open(&path)
            }
            other => other,
        };
        file.and_then(|mut file| {
            file.write_all(hex::encode(key).as_bytes())?;
            file.sync_all()
        })
        .map_err(|e| format!("Failed to write the settings signing key: {e}"))?;
        tracing::info!("Generated a new settings signing key (admin-only)");
        Ok(key.to_vec())
    }

    /// Take back a key [`mint`] made for a migration whose re-sign failed.
    pub(super) fn forget() {
        if let Ok(path) = path() {
            let _ = std::fs::remove_file(path);
        }
    }

    /// Delete the pre-MR-1721 key sources once the file is re-signed: the
    /// Credential Manager entry, and the key file beside settings.json —
    /// through a checked handle (MR-1945), as %APPDATA% is the user's.
    pub(super) fn retire_legacy_sources(settings_path: &Path) {
        if let Ok(entry) = keyring::Entry::new(SETTINGS_HMAC_SERVICE, SETTINGS_HMAC_KEY_NAME) {
            match entry.delete_credential() {
                Ok(()) | Err(keyring::Error::NoEntry) => {}
                Err(e) => tracing::warn!(
                    "Could not delete the old settings key from the credential store: {}",
                    e
                ),
            }
        }
        let key_path = legacy_key_path(settings_path);
        let (Some(dir), Some(name)) = (
            key_path.parent(),
            key_path.file_name().and_then(|n| n.to_str()),
        ) else {
            return;
        };
        let (Some(root), Some(folder)) = (dir.parent(), dir.file_name().and_then(|n| n.to_str()))
        else {
            return;
        };
        match crate::utils::safe_fs::OwnedDir::new(root, &[folder]).remove_file(name) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => tracing::warn!("Could not delete the old settings key file: {}", e),
        }
    }

    /// This account's admin-only key, if it has one.
    pub(super) fn existing() -> Option<Vec<u8>> {
        match read() {
            KeyFile::Key(key) => Some(key),
            KeyFile::Missing | KeyFile::Unreadable => None,
        }
    }

    /// MR-2004: this account's MAC ledger, beside its key.
    fn ledger_path() -> Result<PathBuf, String> {
        let dir = crate::utils::protected_dir::ensure()
            .map_err(|e| format!("admin-only state directory: {e}"))?;
        let user = crate::utils::protected_dir::current_user_sid()
            .map_err(|e| format!("account SID: {e}"))?;
        Ok(dir.join(format!("settings-macs-{user}.txt")))
    }

    /// The ledger: empty when there is none yet. `Err` when it is there and
    /// cannot be read right now: nothing is refused for it then, and nothing
    /// is written over it.
    pub(super) fn ledger() -> Result<super::MacLedger, String> {
        use std::io::Read;
        let path = ledger_path()?;
        let mut text = String::new();
        match std::fs::File::open(&path) {
            Ok(file) => file
                // A ledger is under 17 KB; more is not one of ours.
                .take(64 * 1024)
                .read_to_string(&mut text)
                .map(|_| super::MacLedger::parse(&text))
                .map_err(|e| format!("Failed to read the settings MAC ledger: {e}")),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(super::MacLedger::default()),
            Err(e) => Err(format!("Failed to open the settings MAC ledger: {e}")),
        }
    }

    /// Record that settings.json holds the file signed `mac` now. Written
    /// whole, through a staging file and a rename, in the admin-only
    /// directory nobody unelevated can write. A failure is logged: the next
    /// load records the file again, and until then one replay could pass.
    pub(super) fn record_held(mac: &str) {
        let result = ledger().and_then(|mut ledger| {
            if !ledger.holds(mac) {
                return Ok(());
            }
            let path = ledger_path()?;
            let staging = path.with_extension("txt.tmp");
            std::fs::write(&staging, ledger.render())
                .and_then(|()| std::fs::rename(&staging, &path))
                .map_err(|e| format!("Failed to write the settings MAC ledger: {e}"))
        });
        if let Err(e) = result {
            tracing::warn!("Could not record the settings file's MAC ({e})");
        }
    }
}

/// The settings key as it is now, for other state the elevated client must
/// not take from an unelevated process: the update-resume record (MR-1933).
/// Never mints a key: on Windows a mint would end the settings migration
/// (`protected_key`) before the settings were migrated. Empty when there is
/// no key yet, or it cannot be read.
pub(crate) fn existing_signing_keys() -> Vec<Vec<u8>> {
    #[cfg(windows)]
    {
        protected_key::existing().into_iter().collect()
    }
    #[cfg(not(windows))]
    {
        crate::utils::file_log::settings_path()
            .map(|path| legacy_sources(&path).0)
            .unwrap_or_default()
    }
}

/// A signed file one of the keys verified.
struct Verified {
    key: Vec<u8>,
    settings: AppSettings,
    /// What was loaded is not what is signed (a migration): save it once.
    resave: bool,
}

/// Verify `signed` against each of `keys`, in the current shape and then in
/// the pre-multi-hop one.
fn verify_signed(signed: SignedSettings, keys: &[Vec<u8>]) -> Result<Option<Verified>, LoadError> {
    let settings_json = serde_json::to_string(&signed.settings)
        .map_err(|e| LoadError::Other(format!("Failed to re-serialize settings: {}", e)))?;
    if let Some(key) = keys
        .iter()
        .find(|key| verify_hmac(&settings_json, &signed.hmac, key))
    {
        let port_before = signed.settings.wireguard_port.clone();
        let crash_choice_before = signed.settings.crash_reports_enabled;
        let settings = normalize_loaded_settings(signed.settings);
        // Persist a migration once rather than redo it on every load.
        let resave = settings.wireguard_port != port_before || crash_choice_before;
        return Ok(Some(Verified {
            key: key.clone(),
            settings,
            resave,
        }));
    }

    // Fallback: the file may have been signed by a build whose
    // AppSettings predates newer fields — the HMAC covers the OLD
    // shape's serialization, which the primary check (serialized
    // with the new fields present) can never reproduce. Re-verify
    // against the legacy shape before declaring tampering, else
    // every upgrade would silently reset user settings.
    if let Ok(legacy) = serde_json::to_value(&signed.settings)
        .and_then(serde_json::from_value::<LegacyAppSettingsV1>)
    {
        let legacy_json = serde_json::to_string(&legacy)
            .map_err(|e| LoadError::Other(format!("Failed to serialize legacy settings: {}", e)))?;
        if let Some(key) = keys
            .iter()
            .find(|key| verify_hmac(&legacy_json, &signed.hmac, key))
        {
            tracing::info!("Settings verified against pre-multi-hop shape — migrating signature");
            return Ok(Some(Verified {
                key: key.clone(),
                settings: normalize_loaded_settings(AppSettings::from(legacy)),
                resave: true,
            }));
        }
    }
    Ok(None)
}

/// MR-1721 (Windows): adopt a file that only a pre-MR-1721 source vouches
/// for. Those sources are the user's to read and write, so their key is never
/// carried over: the file is re-signed with a FRESH admin-only key (`sign`
/// mints it) and only then are they deleted. Returns whether the adoption
/// landed.
///
/// A re-sign that fails (M1: a user process holding settings.json without
/// FILE_SHARE_DELETE makes the rename fail, among others) takes the minted key
/// back, so the next load migrates again — and the caller runs the SESSION on
/// secure defaults meanwhile rather than on settings only a user-writable key
/// vouches for. See `protected_key`.
#[must_use]
fn adopt_legacy(path: &Path, settings: &AppSettings, keys: &dyn SettingsKeys) -> bool {
    match write_signed(path, settings, keys) {
        Ok(()) => {
            tracing::info!(
                "Settings re-signed with the admin-only key; the old key sources are retired"
            );
            keys.retire_legacy();
            true
        }
        Err(e) => {
            tracing::warn!(
                "Could not re-sign the settings with the admin-only key: {} (will retry next load, \
                 running on secure defaults until then)",
                e
            );
            keys.undo_mint();
            false
        }
    }
}

/// Whether the settings at `path` are root's and out of this process's reach.
///
/// Off Windows the app connects only as root, and `sudo` on macOS (`sudo -E`
/// on Linux) keeps HOME. That start makes the user's config folder root's
/// alone ([`make_config_dir_private`]), as it must. A later start from Finder
/// or the desktop menu cannot look into it: the file seemed absent, so the
/// screen showed the defaults as if they were what is saved, and every save
/// failed with "try again". Now it says whose the settings are.
#[cfg(unix)]
fn kept_by_root(path: &Path) -> bool {
    path.parent()
        .is_some_and(crate::utils::root_state::is_roots_not_ours)
        && fs::File::open(path).is_err()
}

/// Windows has one config folder per user, and the app is always elevated.
#[cfg(not(unix))]
fn kept_by_root(_path: &Path) -> bool {
    false
}

/// [`load_settings`] for the file at `path`, verified and signed with `keys`.
fn load_at(path: &Path, keys: &dyn SettingsKeys) -> Result<Loaded, LoadError> {
    let _write = SETTINGS_WRITE.lock();

    if kept_by_root(path) {
        tracing::warn!(
            "The settings belong to a start as root: defaults for this session, nothing is saved"
        );
        return Ok(Loaded::AdminOwned(AppSettings::default()));
    }

    if !path.exists() {
        return Ok(Loaded::Saved(AppSettings::default()));
    }

    let content = fs::read_to_string(path).map_err(read_error)?;

    // Try to parse as signed settings (new format)
    if let Ok(signed) = serde_json::from_str::<SignedSettings>(&content) {
        let found = keys.verifying();
        let mac = signed.hmac.clone();
        return match verify_signed(signed, &found.keys)? {
            Some(verified) if found.legacy => {
                if adopt_legacy(path, &verified.settings, keys) {
                    Ok(Loaded::Saved(verified.settings))
                } else {
                    // M1: the adoption did not land, so these settings are
                    // vouched for only by a user-writable key right now. Run
                    // the session on secure defaults and retry next load,
                    // never persisting them.
                    Ok(Loaded::Unverified(AppSettings::default()))
                }
            }
            // MR-2004: genuinely signed, and written over since: an older
            // file put back. Refused like a tampered one: set aside, and the
            // secure defaults stand in its place.
            Some(_) if keys.superseded(&mac) => {
                tracing::warn!(
                    "settings.json is an older signed file put back over a newer one — refusing it"
                );
                Ok(replayed(path, &content, keys))
            }
            Some(verified) => {
                keys.verified_with(&verified.key);
                if verified.resave {
                    if let Err(e) = write_signed(path, &verified.settings, keys) {
                        tracing::warn!(
                            "Failed to save migrated settings: {} (will retry next load)",
                            e
                        );
                        keys.now_holds(&mac);
                    }
                } else {
                    keys.now_holds(&mac);
                }
                Ok(Loaded::Saved(verified.settings))
            }
            None => Ok(no_verifying_key(
                path,
                &content,
                found.key_may_still_exist,
                keys,
            )),
        };
    }

    // Legacy format (unsigned) — migrate by parsing and re-saving with HMAC
    match serde_json::from_str::<AppSettings>(&content) {
        Ok(settings) => {
            let found = keys.verifying();
            if !found.accepts_unsigned {
                // MR-1721: the admin-only key exists, so this file was signed
                // by nothing the elevated client trusts.
                tracing::warn!("settings.json is unsigned where a signed file is required");
                return Ok(no_verifying_key(
                    path,
                    &content,
                    found.key_may_still_exist,
                    keys,
                ));
            }
            tracing::info!("Migrating unsigned settings to HMAC-protected format");
            let settings = normalize_loaded_settings(settings);
            if found.legacy {
                // M1: on Windows an unsigned file is adopted under a fresh
                // admin-only key; if that does not land, run on secure
                // defaults and retry rather than trust an unsigned file.
                if !adopt_legacy(path, &settings, keys) {
                    return Ok(Loaded::Unverified(AppSettings::default()));
                }
            } else if let Err(e) = write_signed(path, &settings, keys) {
                // Log on failure so a persistent failure to upgrade (disk
                // full, permissions, credential store down) is observable
                // rather than silently leaving settings unprotected.
                tracing::warn!(
                    "Failed to migrate settings to HMAC-protected format: {}. Settings remain unsigned and will be retried on next load.",
                    e
                );
            }
            Ok(Loaded::Saved(settings))
        }
        Err(e) => Err(LoadError::Unparseable(format!(
            "Failed to parse settings: {}",
            e
        ))),
    }
}

/// Whether a key that could verify settings.json may exist and be unreadable
/// right now: the credential store could not answer, or the key file is there
/// and could not be read. A store that answered "no key" beside a key file
/// that is missing or not a key is an answer: that key is gone.
fn key_may_still_exist(keystore: &Result<Option<Vec<u8>>, String>, key_file: &KeyFile) -> bool {
    keystore.is_err() || *key_file == KeyFile::Unreadable
}

/// The end of a load whose signed file no readable key verifies.
///
/// While a key may still exist ([`key_may_still_exist`]) the file may be
/// signed by exactly the key that cannot be read: transient, not tampering.
/// Defaults are served for this session (`Unverified`), nothing is minted and
/// nothing is touched, and the next load retries.
///
/// Otherwise every source answered and none verifies: a genuine mismatch, or
/// the key is gone for good (the store holds none, the key file is missing or
/// not a key). Review of #222 (P2): the second case used to count as "cannot
/// be read right now" too, so the file stayed unverified on every load and
/// every save was refused, with no way out. Both now quarantine the file
/// (settings.json.tampered-…, [`aside_path`]) instead of leaving it for a save to silently
/// overwrite — the user's data stays recoverable and the reset is visible on
/// disk — and the defaults load as what is saved ([`quarantine`]). `content`
/// is the file as this load read it: its log choice is taken from those
/// bytes, not from a second read that a brief lock (an antivirus scan) could
/// fail (MR-1956). `keys` sign those defaults like any save.
fn no_verifying_key(
    path: &Path,
    content: &str,
    key_may_still_exist: bool,
    keys: &dyn SettingsKeys,
) -> Loaded {
    if key_may_still_exist {
        tracing::error!(
            "Settings signature matches no readable key while a key source is unreadable — using defaults for this session without resetting"
        );
        return Loaded::Unverified(AppSettings::default());
    }
    tracing::warn!(
        "Settings HMAC verification failed — tampered, or its key is gone. Resetting to defaults."
    );
    let saved = crate::utils::file_log::saved_choice(Ok(content.to_owned()));
    quarantine(path, saved, keys)
}

/// MR-2004: the end of a load whose file verifies but was written over since
/// ([`MacLedger::superseded`]). Not a key that may come back: the file is set
/// aside and the defaults are what is saved now, exactly as for a file no key
/// verifies ([`no_verifying_key`]).
fn replayed(path: &Path, content: &str, keys: &dyn SettingsKeys) -> Loaded {
    let saved = crate::utils::file_log::saved_choice(Ok(content.to_owned()));
    quarantine(path, saved, keys)
}

/// Set `path` aside as tampered ([`aside_path`]) and return the defaults that
/// stand in its place, keeping its "off" on the on-device log (MR-808,
/// MR-1956).
///
/// `saved` is the file's own log choice (`file_log::saved_choice` over the
/// bytes the load read), and [`after_quarantine`] keeps an "off" as it does
/// at start-up. With the log off, those defaults are saved now, signed with
/// `keys` (a parameter so a test can sign without the OS credential store): a
/// quarantine in the middle of a session (the signing key vanished while the
/// app runs) used to leave no file at all, so the next launch read the log as
/// on and the user's "off" was lost. With the log on, nothing is written: no
/// file reads as the default. A file that could not be moved is not written
/// over either; it still says "off" to the next launch.
///
/// AUD-DOC-17: so a file that could not be moved loads as
/// [`Loaded::Unverified`], not `Quarantined`: nothing was set aside, and
/// nothing may be saved over it. It used to read as quarantined, and a reset
/// (`reset_over`) then wrote the defaults over the file and, if that save
/// failed, said it had been set aside. The next load tries the move again.
///
/// MR-2004 (review of #329): the save goes through [`write_signed`], so its
/// MAC is recorded like every other write's. These defaults always sign the
/// same, and a user may once have saved exactly them: unrecorded, that MAC
/// stayed behind a later one in the ledger, and every following load took
/// the app's own file for a replay and quarantined it again.
fn quarantine(
    path: &Path,
    saved: crate::utils::file_log::SavedChoice,
    keys: &dyn SettingsKeys,
) -> Loaded {
    let (defaults, _) = after_quarantine(AppSettings::default(), saved);
    let moved = aside_path(path, "tampered");
    let renamed = (|| {
        let from = file_name_of(path).map_err(|_| ())?;
        let to = moved.file_name().and_then(|n| n.to_str()).ok_or(())?;
        rename_in_config(path, from, to).map_err(|e| {
            tracing::warn!("Could not preserve the unverified settings file: {}", e);
        })
    })();
    if renamed.is_err() {
        return Loaded::Unverified(defaults);
    }
    if !defaults.file_logging_enabled {
        if let Err(e) = write_signed(path, &defaults, keys) {
            tracing::warn!("Could not keep the log switched off after the reset: {}", e);
        }
    }
    Loaded::Quarantined(defaults)
}

/// Internal save function used by both save_settings command and migration
fn save_settings_inner(app: &AppHandle, settings: &AppSettings) -> Result<(), String> {
    // For the choice too: a load notes the one it read under the same lock.
    let _write = SETTINGS_WRITE.lock();
    let path = get_settings_path(app)?;
    write_signed(&path, settings, &OsKeys::new(&path))?;
    crate::commands::killswitch::always_on_chosen(settings.lockdown_mode);
    Ok(())
}

/// [`write_signed_settings`] signed with `keys`, recording the new MAC once
/// the file is in place (MR-2004, [`MacLedger`]): only then, so a write that
/// never landed cannot make the file on disk read as written over. The write
/// and the record hold [`SETTINGS_WRITE`] together: two saves recorded in the
/// other order than they landed would leave the file's own MAC written over.
fn write_signed(
    path: &Path,
    settings: &AppSettings,
    keys: &dyn SettingsKeys,
) -> Result<(), String> {
    let _write = SETTINGS_WRITE.lock();
    let mut mac = None;
    write_signed_settings(path, settings, |json| {
        let signed = keys.sign(json)?;
        mac = Some(signed.clone());
        Ok(signed)
    })?;
    if let Some(mac) = mac {
        keys.now_holds(&mac);
    }
    Ok(())
}

/// Serialises every settings write in this process (REVIEW-WIN-006).
///
/// `save_settings` is an async command, so two saves run in parallel on the
/// runtime, and since the UI mirrors the chosen server into
/// `preferred_server_id` with no user action, a background save racing a
/// toggle is ordinary. Both used to write the SAME `settings.json.tmp` and
/// rename it: one truncated the file the other was writing, one renamed a
/// partial file into place (which then failed its HMAC on the next load and
/// was quarantined, resetting every preference), or the second rename found
/// nothing and the UI rolled the user's change back with "Couldn't save".
/// The lock also covers the key read, so two first-run saves cannot mint two
/// different signing keys.
///
/// Re-entrant, so a read-modify-write can hold it across the load — whose
/// legacy-format migrations save — and the save (REVIEW-WIN2-023, see
/// `clear_account_choices`).
static SETTINGS_WRITE: parking_lot::ReentrantMutex<()> = parking_lot::const_reentrant_mutex(());

/// Sign `settings` with `sign` and write them to `path`, the whole save under
/// [`SETTINGS_WRITE`]. `sign` is a parameter so a test can sign without the
/// OS credential store.
fn write_signed_settings(
    path: &Path,
    settings: &AppSettings,
    sign: impl FnOnce(&str) -> Result<String, String>,
) -> Result<(), String> {
    let _write = SETTINGS_WRITE.lock();

    // The config folder is created (verified, held) by `write_atomically`.
    let settings_json =
        serde_json::to_string(settings).map_err(|e| format!("Failed to serialize: {}", e))?;
    let signed = SignedSettings {
        settings: settings.clone(),
        hmac: sign(&settings_json)?,
    };
    let content = serde_json::to_string_pretty(&signed)
        .map_err(|e| format!("Failed to serialize signed settings: {}", e))?;
    write_atomically(path, &content)
}

/// The config directory `settings.json` sits in, as an [`OwnedDir`] rooted at
/// the OS config folder: `<config dir>/<identifier>`. The elevated client
/// writes there in the user's %APPDATA%, so every create/rename goes through
/// this (MR-1945 H1), and the whole directory is held open for the process
/// lifetime (`file_log::hold_app_dirs`) so it cannot be swapped for a junction.
fn config_dir(path: &Path) -> Result<OwnedDir, String> {
    let parent = path
        .parent()
        .ok_or_else(|| "settings path has no directory".to_string())?;
    let identifier = parent
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| "settings directory has no name".to_string())?;
    let root = parent
        .parent()
        .ok_or_else(|| "config directory has no parent".to_string())?;
    Ok(OwnedDir::new(root, &[identifier]))
}

/// What root keeps in the config folder: carried over when
/// [`make_config_dir_private`] sets a folder aside.
#[cfg(unix)]
const CONFIG_FILES: [&str; 3] = [
    "settings.json",
    "settings_hmac.key",
    crate::commands::consent::FILE_NAME,
];

/// Serialises [`make_config_dir_private`]: two writes setting the same folder
/// aside at once would set aside the new one too.
#[cfg(unix)]
static CONFIG_DIR_CHECK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// MR-2089 (review of #327): make the config folder `dir` ours alone before
/// root reads or writes in it, at start-up (`file_log::hold_app_dirs`) and
/// before every write ([`write_atomically`]), rather than refuse it for good.
///
/// The first check refused every save, key and consent write in a folder the
/// app itself had made: one an unprivileged launch from the desktop menu or
/// Finder made (that user's), before a launch as root that kept HOME; or one
/// root made under a umask of 002 (0775). Now (`root_state::make_private`): a
/// folder of ours that our own group can write is made 0700; anything else
/// that is not ours alone is, for root, set aside as
/// `uk.birdo.vpn.desktop.untrusted-<time>` and made anew, 0700, with the
/// settings, their key and the consent record carried over only where root
/// itself wrote them. What anyone else could have written stays behind, so
/// those settings start from the secure defaults, as after a quarantine
/// ([`no_verifying_key`]). New folders are made 0700 (`safe_fs`). A process
/// that is not root moves nothing, and the error names the folder to delete.
#[cfg(unix)]
pub(crate) fn make_config_dir_private(dir: &Path) -> std::io::Result<()> {
    let _check = CONFIG_DIR_CHECK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    match crate::utils::root_state::make_private(dir, &CONFIG_FILES)? {
        crate::utils::root_state::Made::AsItWas => {}
        crate::utils::root_state::Made::Tightened => {
            tracing::warn!("The config folder was writable by its group: made owner-only");
        }
        crate::utils::root_state::Made::SetAside(_) => {
            tracing::warn!(
                "The config folder was not root's alone: set aside and made anew. Settings \
                 root did not write itself start from the defaults."
            );
        }
    }
    Ok(())
}

/// FIX-2-6: write to a temp file, then rename over `path`, so a crash or a
/// power cut mid-write never leaves a torn settings file.
///
/// MR-1945 H1: the staging file is CREATED NEW under a random name through a
/// checked handle (never `fs::write` to a predictable path a user could have
/// turned into a symlink), and both it and the rename act inside the config
/// directory the app holds open. A failure deletes the staging file through a
/// checked handle too.
pub(crate) fn write_atomically(path: &Path, content: &str) -> Result<(), String> {
    let dir = config_dir(path)?;
    // MR-2089: off Windows root writes here, in a folder under HOME, which is
    // the user's own whenever the launch kept it (`sudo -E`; `sudo` on
    // macOS). So only while the folder is ours alone: owned by the effective
    // user, writable by nobody else, made so first where it can be
    // ([`make_config_dir_private`]). (On Windows it is the user's %APPDATA% by
    // design, and the checked handles below are what guard it, MR-1945.)
    #[cfg(unix)]
    make_config_dir_private(dir.path())
        .map_err(|e| format!("Refusing to write in the config folder: {}", e))?;
    // R5: created inside verified, held parents and held from then on (the
    // start-up hold usually got there first); never `create_dir_all` by path.
    dir.ensure_held()
        .map_err(|e| format!("Failed to create config dir: {}", e))?;
    #[cfg(unix)]
    crate::utils::root_state::check_private_dir(dir.path())
        .map_err(|e| format!("Refusing to write in the config folder: {}", e))?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| "settings file has no name".to_string())?;
    let tmp = format!("{name}.{:016x}.tmp", rand::random::<u64>());

    let mut staging = dir
        .create_new(&tmp)
        .map_err(|e| format!("Failed to create temp settings: {}", e))?;
    let written = std::io::Write::write_all(&mut staging, content.as_bytes())
        .and_then(|()| staging.sync_all());
    drop(staging);
    if let Err(e) = written {
        let _ = dir.remove_file(&tmp);
        return Err(format!("Failed to write temp settings: {}", e));
    }
    dir.rename_within(&tmp, name).map_err(|e| {
        let _ = dir.remove_file(&tmp);
        format!("Failed to atomically replace settings file: {}", e)
    })
}

/// Save application settings
#[tauri::command]
pub async fn save_settings(app: AppHandle, settings: AppSettings) -> Result<bool, IpcError> {
    let stealth_off = !settings.stealth_mode;
    let session = app.clone();
    let saved = off_the_runtime(move || save_settings_blocking(&app, &settings)).await?;
    if stealth_off {
        // Beside the answer: this may wait for a connect in progress, and a
        // save never waits for the engine.
        tauri::async_runtime::spawn(async move {
            if let Some(ar) = session.try_state::<crate::vpn::AutoReconnectService>() {
                ar.stealth_turned_off().await;
            }
        });
    }
    Ok(saved)
}

/// The whole-object save behind `save_settings`. Holds the settings lock
/// across the check and the write, so a file cannot turn unverifiable in
/// between.
fn save_settings_blocking(app: &AppHandle, settings: &AppSettings) -> Result<bool, IpcError> {
    let _write = SETTINGS_WRITE.lock();
    may_save_over(load_settings(app))?;
    save_settings_inner(app, settings).map_err(IpcError::unknown)?;
    // The on-device log's switch (MR-808) saves through here, and takes
    // effect at once, whichever screen saved.
    crate::utils::file_log::apply(settings.file_logging_enabled);
    tracing::info!("Settings saved successfully");
    Ok(true)
}

/// Settings are per MACHINE, but the server a session dials is one ACCOUNT's
/// choice: the UI mirrors the user's server into `preferred_server_id`, and
/// the armed Multi-Hop route, so tray Quick Connect dials what the Connect
/// button would. Left behind, the next account to sign in on this machine had
/// its first tray Quick Connect dial the previous user's server
/// (REVIEW-WIN-007) — or the previous user's Multi-Hop pair, which the first
/// fix left out (REVIEW-WIN2-023). Returns whether anything changed.
pub(crate) fn forget_account_choices(settings: &mut AppSettings) -> bool {
    let server = settings.preferred_server_id.take().is_some();
    let country = settings.preferred_server_country.take().is_some();
    let entry = settings.multi_hop_entry_node_id.take().is_some();
    let exit = settings.multi_hop_exit_node_id.take().is_some();
    let armed = std::mem::take(&mut settings.multi_hop_enabled);
    server || country || entry || exit || armed
}

/// [`forget_account_choices`] on the settings file, at every account boundary
/// (sign-out, deletion, an expired session). Best effort: a sign-out must not
/// fail over it. Writes only when there was something to forget, so settings
/// served as defaults (an unreadable signing key) are never written over the
/// real file. The whole read-modify-write holds the settings lock, so a
/// concurrent save (the UI's preferred-server mirror) cannot land between the
/// read and the write and put the old server back (REVIEW-WIN2-023).
///
/// On the blocking pool (review of #222): it is file and credential-store
/// I/O, and every caller is an async command (sign-out, account deletion, an
/// expired session).
pub(crate) async fn clear_account_choices(app: &AppHandle) {
    let app = app.clone();
    if let Err(e) = tokio::task::spawn_blocking(move || forget_saved_account_choices(&app)).await {
        tracing::warn!("Could not clear the account's server: {}", e);
    }
}

fn forget_saved_account_choices(app: &AppHandle) {
    let _write = SETTINGS_WRITE.lock();
    match load_settings_sync(app) {
        Ok(mut settings) => {
            if forget_account_choices(&mut settings) {
                if let Err(e) = save_settings_inner(app, &settings) {
                    tracing::warn!("Could not clear the signed-out account's server: {}", e);
                }
            }
        }
        Err(e) => tracing::warn!(
            "Could not read settings to clear the account's server: {}",
            e
        ),
    }
}

/// Put the tunnel-shaping settings that the failed change (`attempted`) moved
/// back to `good` over what is saved now, and save: the revert of a settings
/// change the live session could not apply (WIN-FIX-3,
/// `vpn::reapply_vpn_settings`). Returns what was saved. On the blocking
/// pool, like the commands (review of #222).
pub(crate) async fn restore_tunnel_settings(
    app: &AppHandle,
    good: &AppSettings,
    attempted: &AppSettings,
) -> Result<AppSettings, String> {
    let (app, good, attempted) = (app.clone(), good.clone(), attempted.clone());
    tokio::task::spawn_blocking(move || restore_tunnel_settings_now(&app, &good, &attempted))
        .await
        .map_err(|e| format!("Settings task failed: {e}"))?
}

fn restore_tunnel_settings_now(
    app: &AppHandle,
    good: &AppSettings,
    attempted: &AppSettings,
) -> Result<AppSettings, String> {
    let _write = SETTINGS_WRITE.lock();
    let restored = restored_over(load_settings(app)?, good, attempted)?;
    save_settings_inner(app, &restored)?;
    Ok(restored)
}

/// What the revert saves, over what was `loaded` (WIN3-010). Never over the
/// defaults a load serves while it cannot verify the file: saved, they
/// replaced the user's kill switch, lockdown, autostart, server and every
/// other preference with defaults. The revert then fails, and the error the
/// reapply met stands.
fn restored_over(
    loaded: Loaded,
    good: &AppSettings,
    attempted: &AppSettings,
) -> Result<AppSettings, String> {
    verified(loaded)
        .map(|current| with_tunnel_settings_of(current, good, attempted))
        .map_err(|refusal| refusal.message)
}

/// What is saved, for a change made on top of it — or a refusal when the
/// load could only serve defaults because it cannot verify the file
/// (WIN3-010). Those are not the user's settings: written back, they replace
/// every preference, and the save may mint a new signing key the old file
/// never verifies against again.
///
/// The refusal has its own code, `settings_unverified` (review of #222): the
/// UI offers a reset with it (`reset_settings`), the way out when the key
/// source stays unreadable. Settings that are root's ([`kept_by_root`]) answer
/// `settings_admin_owned`, which no reset can help.
fn verified(loaded: Loaded) -> Result<AppSettings, IpcError> {
    match loaded {
        Loaded::Saved(settings) | Loaded::Quarantined(settings) => Ok(settings),
        Loaded::Unverified(_) => Err(IpcError::new(
            IpcErrorCode::SettingsUnverified,
            "the settings file could not be verified, so it was left as it is",
        )),
        Loaded::AdminOwned(_) => Err(IpcError::new(
            IpcErrorCode::SettingsAdminOwned,
            "the settings belong to BirdoVPN started as an administrator",
        )),
    }
}

/// Whether a whole-object save may replace what is on disk (MR-692).
///
/// `save_settings` writes the object the UI sends, and the UI's copy came from
/// `get_settings` — which, while the signing key is unreadable, serves
/// defaults. The revert already refused to save over such a file; the save
/// itself did not, so the next toggle wrote those defaults over the user's
/// real file. Now it is refused while the file cannot be verified (the UI puts
/// the toggle back and says the save failed) and goes ahead once it can.
///
/// A file that was read and does not parse at all has nothing a save could
/// lose, and saving stays the way out of it. One that could not be READ is
/// not that (review of #222): an antivirus sharing violation looks the same
/// to the caller, and the file behind it is usually the user's own. The save
/// is refused, and the next one, once the file is readable again, goes ahead.
fn may_save_over(loaded: Result<Loaded, LoadError>) -> Result<(), IpcError> {
    match loaded {
        Ok(loaded) => verified(loaded).map(drop),
        Err(LoadError::Unparseable(_)) => Ok(()),
        Err(error) => Err(error.into()),
    }
}

/// `current` with the settings a live reapply rebuilds the tunnel for put
/// back to `good` — each only where the failed change moved it (`attempted`
/// differs from `good`) and it still holds what was attempted.
///
/// WIN3-009 item 3: the revert used to copy every tunnel setting from `good`,
/// the settings the session connected with. That also threw away changes
/// that were never attempted: one saved while the rebuild ran (the UI holds
/// its saves for a while, not for ever, and `scheduleReapply` does nothing
/// mid-switch), or one saved earlier that no rebuild took up. A setting the
/// change did not move keeps what is saved, and so does one changed again
/// since to ANOTHER value. One saved again with the very value attempted
/// cannot be told from the attempt here, and goes back to `good` with it
/// (MR-2016: this used to say every setting changed again since was kept).
/// Anything that shapes no tunnel (a notification toggle, the server the user
/// picked) is not part of the revert at all.
///
/// MR-2016, accepted as it is: what is kept was never connected with, and
/// the revert's rebuild (`vpn::reapply_vpn_settings` → `reconnect_following`,
/// through `connect_session_for`, which reads this file) dials it as saved.
/// Those are the user's own later choices, which the next reapply would apply
/// anyway. Rebuilding on `good` alone instead would leave the session running
/// on settings the file no longer holds, which the UI shows. A rebuild that
/// fails on one of them ends like any failed rebuild: in `error`, fail-closed
/// where the kill switch is armed, with Disconnect and Retry.
fn with_tunnel_settings_of(
    current: AppSettings,
    good: &AppSettings,
    attempted: &AppSettings,
) -> AppSettings {
    fn back<T: PartialEq + Clone>(current: T, good: &T, attempted: &T) -> T {
        if attempted != good && current == *attempted {
            good.clone()
        } else {
            current
        }
    }
    AppSettings {
        custom_dns: back(current.custom_dns, &good.custom_dns, &attempted.custom_dns),
        local_network_sharing: back(
            current.local_network_sharing,
            &good.local_network_sharing,
            &attempted.local_network_sharing,
        ),
        wireguard_port: back(
            current.wireguard_port,
            &good.wireguard_port,
            &attempted.wireguard_port,
        ),
        wireguard_mtu: back(
            current.wireguard_mtu,
            &good.wireguard_mtu,
            &attempted.wireguard_mtu,
        ),
        stealth_mode: back(
            current.stealth_mode,
            &good.stealth_mode,
            &attempted.stealth_mode,
        ),
        quantum_protection: back(
            current.quantum_protection,
            &good.quantum_protection,
            &attempted.quantum_protection,
        ),
        dns_filtering: back(
            current.dns_filtering,
            &good.dns_filtering,
            &attempted.dns_filtering,
        ),
        split_tunneling_enabled: back(
            current.split_tunneling_enabled,
            &good.split_tunneling_enabled,
            &attempted.split_tunneling_enabled,
        ),
        split_tunnel_apps: back(
            current.split_tunnel_apps,
            &good.split_tunnel_apps,
            &attempted.split_tunnel_apps,
        ),
        // ON only: the rebuild could not bring the block, and the switch shows
        // that. An OFF is saved for the next connection, whatever this rebuild
        // was for, so it stays.
        lockdown_mode: if attempted.lockdown_mode {
            back(
                current.lockdown_mode,
                &good.lockdown_mode,
                &attempted.lockdown_mode,
            )
        } else {
            current.lockdown_mode
        },
        ..current
    }
}

/// Put the settings back to their defaults: the way out of a file that cannot
/// be verified (`settings_unverified`) when its key source stays unreadable.
/// The UI asks the user to confirm first, and this re-checks under the
/// settings lock ([`resettable`]): only a file that STILL cannot be verified
/// is reset. `Ok(false)`: it verifies again (the key came back), and nothing
/// was touched.
///
/// The file is set aside under a timestamped name (`settings.json.unverified-…`,
/// [`aside_path`]), not deleted — but for manual recovery only: nothing in the
/// app reads it again. The defaults are signed like any save, which with the
/// credential store unreachable mints a new key in the key file; once the
/// store answers again, `sync_hmac_key_sources` writes that new key over the
/// old one there, after which the set-aside file cannot be verified by the
/// app at all. The OS launch-at-login entry is set to the defaults' autostart,
/// so the two agree; the UI then re-reads the settings and rebuilds a live
/// session on them.
#[tauri::command]
pub async fn reset_settings(app: AppHandle) -> Result<bool, IpcError> {
    off_the_runtime(move || {
        let _write = SETTINGS_WRITE.lock();
        let loaded = load_settings(&app);
        let quarantined = matches!(loaded, Ok(Loaded::Quarantined(_)));
        if !resettable(loaded)? {
            tracing::info!("Settings verify again — nothing to reset");
            return Ok(false);
        }
        let path = get_settings_path(&app).map_err(IpcError::unknown)?;
        let defaults = AppSettings::default();
        reset_over(&path, quarantined, || save_settings_inner(&app, &defaults))?;
        crate::utils::file_log::apply(defaults.file_logging_enabled);
        if let Err(e) = apply_autostart(&app, defaults.autostart) {
            tracing::warn!("Settings reset, but launch-at-login was not updated: {}", e);
        }
        tracing::warn!("Settings reset to their defaults at the user's request");
        Ok(true)
    })
    .await
}

/// Whether a reset may go ahead over what a load found: only over a file that
/// still cannot be verified. One that verifies again is left alone
/// (`Ok(false)`), and a load that failed outright is reported. One that the
/// re-check's own load just quarantined (its key gone for good) is a reset
/// already: it goes ahead — there is nothing left to set aside, and the
/// defaults are saved — and is reported as one (round 4 of the review; it
/// used to read as "nothing was reset"). Settings that are root's are refused
/// like any save of them: this process can set nothing aside there.
fn resettable(loaded: Result<Loaded, LoadError>) -> Result<bool, IpcError> {
    match loaded? {
        Loaded::Unverified(_) | Loaded::Quarantined(_) => Ok(true),
        Loaded::Saved(_) => Ok(false),
        root @ Loaded::AdminOwned(_) => verified(root).map(|_| false),
    }
}

/// Set settings.json aside and save the defaults with `save`. If the save
/// fails, the file is put back, so a failed reset leaves things as they were
/// (round 4 of the review: it stayed set aside, with nothing saved and the
/// user told only that the reset failed). If even that rename fails, the
/// error says the file is still set aside. `quarantined`: the re-check's own
/// load already set the file aside as tampered ([`no_verifying_key`]), so
/// there is nothing here to put back, and the error says where it went
/// (round 5 of the review: it said "not reset"). Nothing is set aside again
/// then (MR-1956): what that quarantine left at `path`, if anything, is the
/// defaults it saved with the log off ([`quarantine`]). The save replaces
/// them atomically, and a failed save leaves them in place.
fn reset_over(
    path: &Path,
    quarantined: bool,
    save: impl FnOnce() -> Result<(), String>,
) -> Result<(), IpcError> {
    let aside = if quarantined {
        None
    } else {
        set_aside(path, "unverified")?
    };
    let Err(e) = save() else {
        return Ok(());
    };
    let put_back = aside.as_ref().map(|aside| {
        let from = aside
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| std::io::Error::other("aside path has no file name"))?;
        let to = file_name_of(path).map_err(|_| std::io::Error::other("no settings name"))?;
        rename_in_config(path, from, to)
    });
    Err(IpcError::unknown(match put_back {
        Some(Err(back)) => format!(
            "The defaults could not be saved ({e}), and the settings file stays set aside \
                 (settings.json.unverified-…): {back}"
        ),
        None if quarantined => format!(
            "The settings file was set aside (settings.json.tampered-…), but the defaults \
                 could not be saved: {e}"
        ),
        _ => format!("The defaults could not be saved, so the settings were not reset: {e}"),
    }))
}

/// Where to move settings.json aside to: `settings.json.<tag>-<UTC time>`,
/// with a counter when that name is taken. A fixed name was replaced by the
/// next quarantine or reset (a rename onto an existing file replaces it on
/// Windows), destroying the copy an earlier one had kept.
/// The leaf file name of `path`, for the checked renames below.
fn file_name_of(path: &Path) -> Result<&str, IpcError> {
    path.file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| IpcError::unknown("settings path has no file name"))
}

/// Rename `from` to `to` (both leaf names) inside the config directory, through
/// the checked, directory-handle-relative rename (MR-1945 MEDIUM 1): never a
/// by-path `fs::rename` a junction swap could redirect.
fn rename_in_config(path: &Path, from: &str, to: &str) -> std::io::Result<()> {
    let dir = config_dir(path).map_err(std::io::Error::other)?;
    dir.rename_within(from, to)
}

fn aside_path(path: &Path, tag: &str) -> PathBuf {
    let base = format!(
        "settings.json.{tag}-{}",
        chrono::Utc::now().format("%Y%m%dT%H%M%SZ")
    );
    let mut candidate = path.with_file_name(&base);
    let mut n = 2;
    while candidate.exists() {
        candidate = path.with_file_name(format!("{base}-{n}"));
        n += 1;
    }
    candidate
}

/// Move settings.json aside ([`aside_path`]), saying where to; nothing to do
/// (`None`) when there is none.
fn set_aside(path: &Path, tag: &str) -> Result<Option<PathBuf>, IpcError> {
    let aside = aside_path(path, tag);
    let from = file_name_of(path)?;
    let to = aside
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| IpcError::unknown("aside path has no file name"))?;
    match rename_in_config(path, from, to) {
        Ok(()) => Ok(Some(aside)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(IpcError::unknown(format!(
            "Could not set the settings file aside: {e}"
        ))),
    }
}

/// Enable or disable autostart
#[tauri::command]
pub async fn set_autostart(app: AppHandle, enabled: bool) -> Result<bool, IpcError> {
    off_the_runtime(move || set_autostart_blocking(&app, enabled)).await
}

fn set_autostart_blocking(app: &AppHandle, enabled: bool) -> Result<bool, IpcError> {
    // MR-692: read first. A file that cannot be verified is not saved over,
    // and the launch task is not changed for a setting that cannot be saved.
    let _write = SETTINGS_WRITE.lock();
    let mut settings = verified(load_settings(app)?)?;

    apply_autostart(app, enabled).map_err(IpcError::unknown)?;

    // Also update settings file
    settings.autostart = enabled;
    save_settings_inner(app, &settings).map_err(IpcError::unknown)?;

    Ok(true)
}

/// Point the OS launch-at-login entry at `enabled`: the elevated launch task
/// on Windows, the autostart plugin elsewhere.
fn apply_autostart(app: &AppHandle, enabled: bool) -> Result<(), String> {
    #[cfg(windows)]
    {
        set_autostart_windows(app, enabled)
    }

    #[cfg(not(windows))]
    {
        use tauri_plugin_autostart::ManagerExt;

        let autostart = app.autolaunch();
        if enabled {
            autostart
                .enable()
                .map_err(|e| format!("Failed to enable autostart: {}", e))
        } else {
            autostart
                .disable()
                .map_err(|e| format!("Failed to disable autostart: {}", e))
        }
    }
}

/// The launch-at-login task's name (the uninstaller removes it by name).
#[cfg_attr(not(windows), allow(dead_code))]
const LAUNCH_TASK: &str = "BirdoVPN Launch At Login";

/// How long one `schtasks` call may take. It runs under the settings lock
/// (set_autostart's read-modify-write), which every save and the kill
/// switch's preference read wait on, so a hung one must not hold them for
/// good (round 3 of the review of #222).
#[cfg(windows)]
const SCHTASKS_LIMIT: std::time::Duration = std::time::Duration::from_secs(15);

#[cfg(windows)]
fn schtasks(args: &[&str]) -> Result<std::process::Output, String> {
    crate::utils::output_within(
        crate::utils::hidden_cmd("schtasks").args(args),
        SCHTASKS_LIMIT,
    )
    .map_err(|e| format!("Failed to run schtasks: {}", e))
}

/// The `schtasks /Create` arguments for the launch-at-login task: an
/// elevated logon trigger for `exe`. The action is quoted here — Task
/// Scheduler splits an unquoted "C:\Program Files\…" at the first space.
#[cfg_attr(not(windows), allow(dead_code))]
fn launch_task_create_args(name: &str, exe: &std::path::Path) -> Vec<String> {
    [
        "/Create",
        "/F",
        "/TN",
        name,
        "/TR",
        &format!("\"{}\"", exe.display()),
        "/SC",
        "ONLOGON",
        "/RL",
        "HIGHEST",
    ]
    .iter()
    .map(|a| a.to_string())
    .collect()
}

/// The settings of the launch-at-login task that `schtasks` has no switch
/// for.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(not(windows), allow(dead_code))]
struct LaunchSettings {
    /// It starts while the PC runs on battery power.
    starts_on_battery: bool,
    /// It runs on when the PC changes over to battery power.
    stays_on_battery: bool,
    /// How long it may run, as ISO 8601; "PT0S" is no time limit.
    time_limit: String,
}

impl LaunchSettings {
    #[cfg_attr(not(windows), allow(dead_code))]
    fn wanted() -> Self {
        Self {
            starts_on_battery: true,
            stays_on_battery: true,
            time_limit: "PT0S".into(),
        }
    }
}

/// What [`update_launch_task_with`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(not(windows), allow(dead_code))]
enum LaunchTask {
    AsWanted,
    Created,
    Updated,
    /// The task is there, but without [`LaunchSettings::wanted`]. It stays,
    /// and the next start tries again.
    NotUpdated(String),
}

/// `create` the launch task if it is missing, and `set` its settings, also
/// those of a task that is there already. Everything else in such a task
/// stays as it is, and no task is taken away here.
#[cfg_attr(not(windows), allow(dead_code))]
fn update_launch_task_with(
    exists: impl FnOnce() -> Result<bool, String>,
    create: impl FnOnce() -> Result<(), String>,
    set: impl FnOnce() -> Result<bool, String>,
) -> Result<LaunchTask, String> {
    let there = exists()?;
    if !there {
        create()?;
    }
    Ok(match set() {
        Err(e) => LaunchTask::NotUpdated(e),
        Ok(_) if !there => LaunchTask::Created,
        Ok(true) => LaunchTask::Updated,
        Ok(false) => LaunchTask::AsWanted,
    })
}

#[cfg(windows)]
fn read_launch_settings(
    settings: &windows::Win32::System::TaskScheduler::ITaskSettings,
) -> windows::core::Result<LaunchSettings> {
    use windows::Win32::Foundation::VARIANT_BOOL;

    let mut no_start = VARIANT_BOOL::default();
    let mut stop = VARIANT_BOOL::default();
    let mut time_limit = windows::core::BSTR::new();
    // SAFETY: every pointer is to a local of the type that the getter writes.
    unsafe {
        settings.DisallowStartIfOnBatteries(&mut no_start)?;
        settings.StopIfGoingOnBatteries(&mut stop)?;
        settings.ExecutionTimeLimit(&mut time_limit)?;
    }
    Ok(LaunchSettings {
        starts_on_battery: !no_start.as_bool(),
        stays_on_battery: !stop.as_bool(),
        time_limit: time_limit.to_string(),
    })
}

/// The root folder of the Task Scheduler. COM must be up on this thread.
#[cfg(windows)]
fn task_folder() -> windows::core::Result<windows::Win32::System::TaskScheduler::ITaskFolder> {
    use windows::core::BSTR;
    use windows::Win32::System::Com::{CoCreateInstance, CLSCTX_INPROC_SERVER};
    use windows::Win32::System::TaskScheduler::{ITaskService, TaskScheduler};
    use windows::Win32::System::Variant::VARIANT;

    let none = VARIANT::default();
    // SAFETY: plain calls; empty variants mean this computer and this user.
    unsafe {
        let service: ITaskService = CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER)?;
        service.Connect(&none, &none, &none, &none)?;
        service.GetFolder(&BSTR::from("\\"))
    }
}

/// Give the task `name` [`LaunchSettings::wanted`]; `false` if it has them.
/// The rest of its definition is registered again as it was read, and only
/// over a task that is still there. No file is involved, as `schtasks /Create
/// /XML` would need one.
#[cfg(windows)]
fn set_launch_settings_here(name: &str) -> windows::core::Result<bool> {
    use windows::core::BSTR;
    use windows::Win32::Foundation::E_UNEXPECTED;
    use windows::Win32::System::TaskScheduler::{ITaskSettings, TASK_LOGON_TYPE, TASK_UPDATE};
    use windows::Win32::System::Variant::VARIANT;

    let wanted = LaunchSettings::wanted();
    let check = |settings: &ITaskSettings| {
        if read_launch_settings(settings)? == wanted {
            Ok(())
        } else {
            Err(windows::core::Error::from(E_UNEXPECTED))
        }
    };
    let name = BSTR::from(name);
    let none = VARIANT::default();
    let folder = task_folder()?;
    // SAFETY: plain calls on interfaces held here, and a pointer to a local.
    // Empty variants leave the task's user as the definition names him.
    unsafe {
        let definition = folder.GetTask(&name)?.Definition()?;
        let settings = definition.Settings()?;
        if read_launch_settings(&settings)? == wanted {
            return Ok(false);
        }
        settings.SetDisallowStartIfOnBatteries((!wanted.starts_on_battery).into())?;
        settings.SetStopIfGoingOnBatteries((!wanted.stays_on_battery).into())?;
        settings.SetExecutionTimeLimit(&BSTR::from(wanted.time_limit.as_str()))?;
        check(&settings)?;
        let mut logon = TASK_LOGON_TYPE::default();
        definition.Principal()?.LogonType(&mut logon)?;
        folder.RegisterTaskDefinition(
            &name,
            &definition,
            TASK_UPDATE.0,
            &none,
            &none,
            logon,
            &none,
        )?;
        check(&folder.GetTask(&name)?.Definition()?.Settings()?)?;
    }
    Ok(true)
}

/// Run `work` with COM up, on a thread of its own: COM belongs to a thread,
/// and the caller waits [`SCHTASKS_LIMIT`] at most, as for `schtasks`.
#[cfg(windows)]
fn on_com_thread<T: Send + 'static>(
    work: impl FnOnce() -> windows::core::Result<T> + Send + 'static,
) -> Result<T, String> {
    use windows::Win32::System::Com::{CoInitializeEx, CoUninitialize, COINIT_MULTITHREADED};

    let (answer, answered) = std::sync::mpsc::channel();
    crate::utils::run_on_helper_for("birdo-launch-task", SCHTASKS_LIMIT, move || {
        // Of an error only the code is kept: the error itself can hold an
        // interface, and its text the name of the user.
        // SAFETY: this thread is ours alone.
        let up = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) }.ok();
        let result = up.map_err(|e| e.code()).and_then(|()| {
            let result = work().map_err(|e| e.code());
            // SAFETY: no interface is left, neither of `work` nor of its error.
            unsafe { CoUninitialize() };
            result
        });
        let _ = answer.send(result.map_err(|code| format!("error {code}")));
    });
    answered
        .try_recv()
        .unwrap_or_else(|_| Err(format!("no answer within {SCHTASKS_LIMIT:?}")))
}

#[cfg(windows)]
fn set_launch_settings(name: &str) -> Result<bool, String> {
    let name = name.to_owned();
    on_com_thread(move || set_launch_settings_here(&name))
}

#[cfg(windows)]
fn create_launch_task(name: &str, exe: &std::path::Path) -> Result<(), String> {
    let args = launch_task_create_args(name, exe);
    let out = schtasks(&args.iter().map(String::as_str).collect::<Vec<_>>())?;
    if !out.status.success() {
        return Err(format!(
            "Failed to register the launch-at-login task: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(())
}

/// schtasks error text is localized, so existence is probed by exit code
/// rather than by parsing "cannot find" out of its stderr.
#[cfg(windows)]
fn launch_task_exists(name: &str) -> Result<bool, String> {
    Ok(schtasks(&["/Query", "/TN", name])?.status.success())
}

/// The start-up look at the launch task.
#[cfg(windows)]
fn update_launch_task(name: &str, exe: &std::path::Path) -> Result<LaunchTask, String> {
    update_launch_task_with(
        || launch_task_exists(name),
        || create_launch_task(name, exe),
        || set_launch_settings(name),
    )
}

/// The toggle: the task is made, whether or not one is there.
#[cfg(windows)]
fn make_launch_task(name: &str, exe: &std::path::Path) -> Result<LaunchTask, String> {
    update_launch_task_with(
        || Ok(false),
        || create_launch_task(name, exe),
        || set_launch_settings(name),
    )
}

#[cfg(windows)]
fn this_exe() -> Result<PathBuf, String> {
    std::env::current_exe().map_err(|e| format!("Failed to resolve the app path: {}", e))
}

/// Windows launch-at-login via a logon-triggered Scheduled Task.
///
/// The exe manifest is `requireAdministrator`, and Windows never launches an
/// elevated binary from the HKCU Run key (where tauri-plugin-autostart writes)
/// — the entry is silently skipped with ERROR_ELEVATION_REQUIRED, so the
/// toggle appeared to work but the app never started. A Scheduled Task with
/// `/RL HIGHEST` is the supported way to autostart elevated without a UAC
/// prompt; creating one needs admin, which this process always has.
#[cfg(windows)]
fn set_autostart_windows(app: &AppHandle, enabled: bool) -> Result<(), String> {
    // Older builds wrote the useless Run-key entry; clear it on either toggle
    // so it stops logging an elevation failure at every logon.
    {
        use tauri_plugin_autostart::ManagerExt;
        let _ = app.autolaunch().disable();
    }

    if enabled {
        if let LaunchTask::NotUpdated(e) = make_launch_task(LAUNCH_TASK, &this_exe()?)? {
            tracing::warn!("Could not update the launch-at-login task: {}", e);
        }
        tracing::info!("Registered elevated launch-at-login task");
    } else if launch_task_exists(LAUNCH_TASK)? {
        let out = schtasks(&["/Delete", "/F", "/TN", LAUNCH_TASK])?;
        if !out.status.success() {
            return Err(format!(
                "Failed to remove the launch-at-login task: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        tracing::info!("Removed launch-at-login task");
    }
    Ok(())
}

/// Put the launch-at-login task back when the setting says it should exist
/// and it does not (REVIEW-WIN2-011). A GUI upgrade runs the OLD version's
/// uninstaller, whose last step deletes the task whatever the reason for the
/// uninstall; nothing re-created it while the toggle still read ON, so the
/// next boot did not start BirdoVPN and an auto-connect user booted
/// unprotected. Called at every start with the setting on, off the main
/// thread (schtasks is a process); a task that exists only gets its
/// [`LaunchSettings`].
#[cfg(windows)]
pub fn restore_launch_at_login_task() {
    std::thread::spawn(|| {
        let updated = this_exe().and_then(|exe| update_launch_task(LAUNCH_TASK, &exe));
        match updated {
            Ok(LaunchTask::AsWanted) => {}
            Ok(LaunchTask::Created) => {
                tracing::info!("Re-created the missing launch-at-login task")
            }
            Ok(LaunchTask::Updated) => tracing::info!("Updated the launch-at-login task"),
            Ok(LaunchTask::NotUpdated(e)) | Err(e) => {
                tracing::warn!("Could not update the launch-at-login task: {}", e)
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 4231 test case 2. The existing tests are round-trip only
    /// (compute, then verify with the same code), so they would pass just as
    /// happily if the MAC silently became something other than HMAC-SHA256.
    /// A published vector pins the bytes: every settings.json signed by an
    /// older build (hmac 0.12) must still verify under hmac 0.13, and the
    /// only way to prove that without a fixture from the old build is to
    /// prove both agree with the RFC.
    #[test]
    fn hmac_sha256_matches_rfc4231_test_case_2() {
        let key = b"Jefe";
        let data = "what do ya want for nothing?";
        let expected = "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843";
        assert_eq!(compute_hmac(data, key).unwrap(), expected);
        assert!(verify_hmac(data, expected, key));
        // and the hex casing on disk must not matter to verification
        assert!(verify_hmac(data, &expected.to_uppercase(), key));
        // one flipped bit in the stored tag is a tamper
        assert!(!verify_hmac(data, &expected.replace("5bdc", "5bdd"), key));
        // and what is no tag at all verifies nothing
        for bad in ["", "zz", &expected[..62]] {
            assert!(!verify_hmac(data, bad, key), "{bad:?}");
        }
    }

    /// A settings file signed by a pre-multi-hop build must still verify via
    /// the legacy-shape fallback — otherwise every upgrade silently resets
    /// user settings (the primary check re-serializes with the new fields
    /// present, which can never reproduce the old signed JSON).
    #[test]
    fn legacy_signed_settings_verify_via_fallback_after_field_additions() {
        let key: &[u8] = b"unit-test-hmac-key-32-bytes-pad!";
        // What an old build serialized and signed (no multi_hop_* fields).
        let legacy = LegacyAppSettingsV1 {
            autostart: true,
            start_minimized: true,
            killswitch_enabled: true,
            notifications_enabled: true,
            auto_connect: false,
            preferred_server_id: Some("node-7".into()),
            split_tunneling_enabled: true,
            split_tunnel_apps: vec!["C:\\games\\x.exe".into()],
            custom_dns: None,
            protocol: Protocol::Wireguard,
            local_network_sharing: false,
            wireguard_port: "auto".into(),
            wireguard_mtu: 0,
            stealth_mode: false,
            quantum_protection: true,
            lockdown_mode: false,
        };
        let legacy_json = serde_json::to_string(&legacy).unwrap();
        let hmac = compute_hmac(&legacy_json, key).unwrap();

        // The new build parses the same stored JSON into the CURRENT struct.
        let current: AppSettings = serde_json::from_str(&legacy_json).unwrap();

        // Primary verification fails (re-serialization now includes new fields)…
        let current_json = serde_json::to_string(&current).unwrap();
        assert!(
            !verify_hmac(&current_json, &hmac, key),
            "primary check should fail for a legacy-signed file (this test guards the fallback's reason to exist)"
        );

        // …but the legacy-shape fallback reproduces the signed JSON exactly.
        let roundtrip: LegacyAppSettingsV1 = serde_json::to_value(&current)
            .and_then(serde_json::from_value)
            .unwrap();
        let roundtrip_json = serde_json::to_string(&roundtrip).unwrap();
        assert!(
            verify_hmac(&roundtrip_json, &hmac, key),
            "legacy fallback must verify a pre-multi-hop signed settings file"
        );
        // And the migrated settings keep the user's values.
        assert!(current.autostart && current.start_minimized);
        assert_eq!(current.preferred_server_id.as_deref(), Some("node-7"));
        assert!(!current.multi_hop_enabled);
    }

    /// The two non-negotiable defaults shipped in v1.3.30/31: kill switch and
    /// post-quantum protection are both ON for a brand-new install.
    #[test]
    fn default_settings_enforce_killswitch_and_pq_on() {
        let d = AppSettings::default();
        assert!(d.killswitch_enabled, "kill switch must default ON");
        assert!(d.quantum_protection, "post-quantum must default ON");
        assert!(!d.stealth_mode, "stealth (premium) stays off by default");
    }

    /// An older settings file that predates these fields must still load with
    /// kill switch + post-quantum ON, via the `default_true` serde defaults —
    /// so upgrading users inherit the protection without re-saving.
    #[test]
    fn serde_defaults_killswitch_and_pq_true_when_absent() {
        // JSON omits `killswitch_enabled` and `quantum_protection` entirely.
        let json = r#"{
            "autostart": false,
            "start_minimized": false,
            "notifications_enabled": false,
            "auto_connect": false,
            "preferred_server_id": null,
            "split_tunneling_enabled": false,
            "split_tunnel_apps": [],
            "custom_dns": null,
            "protocol": "wireguard"
        }"#;
        let s: AppSettings =
            serde_json::from_str(json).expect("legacy settings should deserialize");
        assert!(s.killswitch_enabled, "absent kill switch must default ON");
        assert!(s.quantum_protection, "absent post-quantum must default ON");
        // TunnelVision fix: a stored config predating lockdown_mode must upgrade
        // to the always-on kill switch, not the routing-only reactive default.
        assert!(s.lockdown_mode, "absent lockdown_mode must default ON");
    }

    /// REGRESSION: the frontend's settingsToRust() payload omits `protocol`
    /// entirely. Without `#[serde(default)]` on the field this fails to
    /// deserialize at the save_settings command boundary ("missing field
    /// protocol"), silently breaking ALL persistence — the exact split-tunnel /
    /// custom-port save failures reported on a fresh install. This asserts the
    /// real frontend shape (no protocol) round-trips.
    #[test]
    fn deserializes_frontend_payload_without_protocol() {
        // Mirrors src/utils/helpers.ts settingsToRust() — note: no `protocol`.
        let json = r#"{
            "killswitch_enabled": true,
            "auto_connect": false,
            "autostart": false,
            "start_minimized": false,
            "notifications_enabled": true,
            "preferred_server_id": null,
            "split_tunneling_enabled": true,
            "split_tunnel_apps": ["chrome.exe"],
            "custom_dns": null,
            "local_network_sharing": false,
            "wireguard_port": "51820",
            "wireguard_mtu": 0,
            "multi_hop_enabled": false,
            "multi_hop_entry_node_id": null,
            "multi_hop_exit_node_id": null,
            "stealth_mode": false,
            "quantum_protection": true
        }"#;
        let s: AppSettings = serde_json::from_str(json)
            .expect("frontend settings payload (no protocol) must deserialize");
        assert!(matches!(s.protocol, Protocol::Wireguard));
        assert!(s.split_tunneling_enabled);
        assert_eq!(s.wireguard_port, "51820");
    }

    /// WIN-FIX-3: a reapply that cannot be applied puts back what the live
    /// session runs on — every tunnel-shaping setting the change moved — and
    /// nothing else.
    #[test]
    fn a_revert_restores_the_tunnel_settings_and_keeps_the_rest() {
        let good = AppSettings::default();
        let changed = AppSettings {
            wireguard_port: "51820".into(),
            wireguard_mtu: 1280,
            custom_dns: Some(vec!["9.9.9.9".into()]),
            local_network_sharing: true,
            stealth_mode: true,
            quantum_protection: false,
            dns_filtering: true,
            split_tunneling_enabled: true,
            split_tunnel_apps: vec!["C:\\apps\\game.exe".into()],
            // Not part of the revert:
            notifications_enabled: true,
            preferred_server_id: Some("fra-1".into()),
            auto_connect: true,
            ..AppSettings::default()
        };
        let restored = with_tunnel_settings_of(changed.clone(), &good, &changed);
        assert_eq!(restored.wireguard_port, good.wireguard_port);
        assert_eq!(restored.wireguard_mtu, good.wireguard_mtu);
        assert_eq!(restored.custom_dns, good.custom_dns);
        assert_eq!(restored.local_network_sharing, good.local_network_sharing);
        assert_eq!(restored.stealth_mode, good.stealth_mode);
        assert_eq!(restored.quantum_protection, good.quantum_protection);
        assert_eq!(restored.dns_filtering, good.dns_filtering);
        assert_eq!(
            restored.split_tunneling_enabled,
            good.split_tunneling_enabled
        );
        assert_eq!(restored.split_tunnel_apps, good.split_tunnel_apps);
        assert!(restored.notifications_enabled);
        assert_eq!(restored.preferred_server_id.as_deref(), Some("fra-1"));
        assert!(restored.auto_connect);
    }

    /// The always-on choice a give-up goes by is the one that is saved: noted
    /// by every load, at the start of the app too, and by every save, each
    /// under the settings lock, so an older read never lands on a newer save.
    /// The stand-in defaults of a file that cannot be verified right now are
    /// nobody's choice; the defaults that took the place of one set aside are
    /// what is saved from then on.
    #[test]
    fn the_always_on_choice_is_the_one_that_is_saved() {
        let with = |lockdown_mode: bool| AppSettings {
            lockdown_mode,
            ..AppSettings::default()
        };
        for on in [true, false] {
            assert_eq!(saved_always_on(&Ok(Loaded::Saved(with(on)))), Some(on));
            assert_eq!(
                saved_always_on(&Ok(Loaded::Quarantined(with(on)))),
                Some(on)
            );
            assert_eq!(saved_always_on(&Ok(Loaded::Unverified(with(on)))), None);
            assert_eq!(saved_always_on(&Ok(Loaded::AdminOwned(with(on)))), None);
        }
        let unreadable = Err(LoadError::Other("x".into()));
        assert_eq!(saved_always_on(&unreadable), None);

        let source = include_str!("settings.rs").replace('\r', "");
        for (signature, work, note) in [
            (
                "fn load_settings(app: &AppHandle) -> Result<Loaded, LoadError> {",
                "load_at(&path, &OsKeys::new(&path))",
                "killswitch::always_on_chosen(always_on);",
            ),
            (
                "fn save_settings_inner(",
                "write_signed(&path, settings, &OsKeys::new(&path))?;",
                "killswitch::always_on_chosen(settings.lockdown_mode);",
            ),
        ] {
            let body = &source[source.find(signature).expect(signature)..];
            let body = &body[..body.find("\n}\n").unwrap()];
            let at = |needle: &str| body.find(needle).expect(needle);
            assert!(at("let _write = SETTINGS_WRITE.lock();") < at(work));
            assert!(at(work) < at(note), "{signature}");
        }
    }

    /// The always-on kill switch is one of them when it was switched ON: a
    /// rebuild that could not take it leaves the session without it, and the
    /// switch must show that. An OFF waits for the next connection by design, so
    /// a rebuild that failed, for whatever other change, does not undo it. A
    /// choice made since stands.
    #[test]
    fn a_revert_puts_always_on_back_to_off_and_never_back_to_on() {
        let with = |lockdown_mode: bool| AppSettings {
            lockdown_mode,
            ..AppSettings::default()
        };
        let revert = |current: bool, good: bool, attempted: bool| {
            with_tunnel_settings_of(with(current), &with(good), &with(attempted)).lockdown_mode
        };
        assert!(!revert(true, false, true), "an ON that could not be taken");
        assert!(
            !revert(false, true, false),
            "an OFF for the next connection"
        );
        // Switched since, or not part of it: what is saved stands.
        assert!(!revert(false, false, true));
        assert!(!revert(false, true, true));
        assert!(revert(true, false, false));
        assert!(revert(true, true, false));
        assert!(revert(true, true, true));
    }

    /// WIN3-009 item 3: a revert puts back only what the failed change moved.
    /// A setting changed since and never attempted (saved while the rebuild
    /// ran, or before it and never taken up) keeps what is saved — also when
    /// it is a setting the change moved and the user moved again.
    #[test]
    fn a_revert_keeps_changes_that_were_never_attempted() {
        let good = AppSettings::default();
        // The change that failed: Stealth Mode on.
        let attempted = AppSettings {
            stealth_mode: true,
            ..good.clone()
        };
        // Saved since, never attempted: an MTU and an excepted app.
        let current = AppSettings {
            wireguard_mtu: 1280,
            split_tunneling_enabled: true,
            split_tunnel_apps: vec!["C:\\apps\\game.exe".into()],
            ..attempted.clone()
        };
        let restored = with_tunnel_settings_of(current, &good, &attempted);
        assert!(!restored.stealth_mode, "the failed change is reverted");
        assert_eq!(restored.wireguard_mtu, 1280, "a later change was undone");
        assert!(restored.split_tunneling_enabled);
        assert_eq!(restored.split_tunnel_apps, vec!["C:\\apps\\game.exe"]);

        // The failed change's own setting, moved again since: the newer
        // choice stands (it was never attempted either).
        let attempted = AppSettings {
            wireguard_mtu: 1300,
            ..good.clone()
        };
        let current = AppSettings {
            wireguard_mtu: 1340,
            ..good.clone()
        };
        let restored = with_tunnel_settings_of(current, &good, &attempted);
        assert_eq!(restored.wireguard_mtu, 1340);

        // A Custom DNS the change turned off comes back — the gate in the UI
        // retries its own switch-off (`custom-dns-gate.ts`, item 4).
        let good = AppSettings {
            custom_dns: Some(vec!["9.9.9.9".into()]),
            ..AppSettings::default()
        };
        let attempted = AppSettings {
            custom_dns: None,
            ..good.clone()
        };
        let restored = with_tunnel_settings_of(attempted.clone(), &good, &attempted);
        assert_eq!(restored.custom_dns, good.custom_dns);
    }

    /// WIN3-010: a revert never saves over the defaults a load serves while
    /// it cannot verify the file (its signing key unreadable): they are not
    /// the user's settings, and saving them replaced every preference. Over
    /// what is really saved it restores as before. The load holds the
    /// settings lock throughout, so a migration's re-save cannot drop a save
    /// that landed after its read.
    #[test]
    fn a_revert_never_saves_over_unverified_defaults() {
        let good = AppSettings {
            wireguard_mtu: 1280,
            ..AppSettings::default()
        };
        let attempted = AppSettings {
            wireguard_mtu: 1420,
            ..AppSettings::default()
        };
        assert!(restored_over(
            Loaded::Unverified(AppSettings::default()),
            &good,
            &attempted
        )
        .is_err());
        let saved = AppSettings {
            killswitch_enabled: false,
            wireguard_mtu: 1420,
            ..AppSettings::default()
        };
        let restored =
            restored_over(Loaded::Saved(saved), &good, &attempted).expect("a verified file");
        assert_eq!(restored.wireguard_mtu, 1280);
        assert!(!restored.killswitch_enabled, "not part of the revert");

        let source = include_str!("settings.rs");
        let body = |signature: &str| {
            let start = source.find(signature).expect(signature);
            let rest = &source[start..];
            &rest[..rest
                .find(
                    "
}",
                )
                .expect("end of fn")]
        };
        let restore = body("fn restore_tunnel_settings_now(");
        assert!(restore.contains("restored_over(load_settings(app)?, good, attempted)?"));
        let load = body("fn load_settings(app: &AppHandle) -> Result<Loaded, LoadError> {");
        let lock = load.find("SETTINGS_WRITE.lock()").expect("the lock");
        assert!(lock < load.find("get_settings_path(app)").unwrap());
        assert!(lock < load.find("load_at(&path, &OsKeys::new(&path))").unwrap());
        let at =
            body("fn load_at(path: &Path, keys: &dyn SettingsKeys) -> Result<Loaded, LoadError> {");
        // The branch that serves defaults and touches nothing, which every
        // unverified file reaches: signed, and (MR-1721) unsigned.
        assert_eq!(at.matches("no_verifying_key(").count(), 2);
        // M1: a legacy adoption that does not land runs on secure defaults
        // (Unverified) rather than on settings a user-writable key vouches
        // for — one for the signed path, one for the unsigned path.
        assert_eq!(
            at.matches("Loaded::Unverified(AppSettings::default())")
                .count(),
            2
        );
        assert_eq!(
            body("fn no_verifying_key(")
                .matches("Loaded::Unverified(AppSettings::default())")
                .count(),
            1
        );
        let lock = at.find("SETTINGS_WRITE.lock()").expect("the lock");
        // MR-2004: its writes sign through `write_signed`, which records the MAC.
        assert!(lock < at.find("write_signed(").unwrap());
        assert!(lock < at.find("adopt_legacy(").unwrap());
    }

    /// WIN-FIX-3: "53" and custom ports, which no relay answers, load as
    /// "auto". MR-920: so does "51820", which no screen can clear any more.
    #[test]
    fn a_dead_wireguard_port_loads_as_auto() {
        for (stored, loaded) in [
            ("auto", "auto"),
            ("51820", "auto"),
            ("53", "auto"),
            ("443", "auto"),
            ("5353", "auto"),
            ("", "auto"),
        ] {
            let settings = normalize_loaded_settings(AppSettings {
                wireguard_port: stored.into(),
                ..AppSettings::default()
            });
            assert_eq!(settings.wireguard_port, loaded, "{stored:?}");
        }
        let mut kept = AppSettings {
            wireguard_port: "auto".into(),
            ..AppSettings::default()
        };
        assert!(!migrate_wireguard_port(&mut kept), "nothing to re-save");
        let mut fixed = AppSettings {
            wireguard_port: "51820".into(),
            ..AppSettings::default()
        };
        assert!(migrate_wireguard_port(&mut fixed), "re-saved once");
        let mut dead = AppSettings {
            wireguard_port: "53".into(),
            ..AppSettings::default()
        };
        assert!(migrate_wireguard_port(&mut dead), "re-saved once");
    }

    /// The kill switch is now a real user preference: a persisted `false` must
    /// be HONORED on load (not force-reset to true), while every other pref also
    /// passes through untouched. Default remains ON (see the two tests above).
    #[test]
    fn normalize_loaded_settings_honors_persisted_killswitch_off() {
        let stored = AppSettings {
            killswitch_enabled: false, // user turned it off — must be respected
            quantum_protection: false, // user opted out of PQ — respected
            stealth_mode: true,
            ..AppSettings::default()
        };
        let loaded = normalize_loaded_settings(stored);
        assert!(
            !loaded.killswitch_enabled,
            "kill switch is a user preference — a persisted OFF must be honored"
        );
        assert!(
            !loaded.quantum_protection,
            "PQ is a real preference — normalize must not flip it"
        );
        assert!(loaded.stealth_mode, "other prefs pass through untouched");
    }

    /// D18 BirdoShield: OFF for a fresh install and OFF when the stored file
    /// predates the field — an upgrade must never silently opt a device into
    /// DNS filtering it did not ask for.
    #[test]
    fn dns_filtering_defaults_off_and_absent_field_loads_off() {
        assert!(
            !AppSettings::default().dns_filtering,
            "BirdoShield is opt-in"
        );
        // The exact 1.4.42 on-disk shape (multi-hop fields present, no
        // dns_filtering) — the frontend payload without the new key.
        let json = r#"{
            "autostart": false,
            "start_minimized": false,
            "killswitch_enabled": true,
            "notifications_enabled": true,
            "auto_connect": false,
            "preferred_server_id": null,
            "split_tunneling_enabled": false,
            "split_tunnel_apps": [],
            "custom_dns": null,
            "protocol": "wireguard",
            "local_network_sharing": false,
            "wireguard_port": "auto",
            "wireguard_mtu": 0,
            "stealth_mode": false,
            "quantum_protection": true,
            "lockdown_mode": true,
            "multi_hop_enabled": false,
            "multi_hop_entry_node_id": null,
            "multi_hop_exit_node_id": null
        }"#;
        let s: AppSettings =
            serde_json::from_str(json).expect("pre-D18 settings must still deserialize");
        assert!(!s.dns_filtering, "absent dns_filtering must load as OFF");
    }

    /// D18 BirdoShield round-trip: `true` survives serialize → deserialize
    /// (so the HMAC covers the user's choice), and `false` is omitted from the
    /// JSON entirely rather than written as `false`.
    #[test]
    fn dns_filtering_round_trips_and_is_omitted_when_off() {
        let on = AppSettings {
            dns_filtering: true,
            ..AppSettings::default()
        };
        let json = serde_json::to_string(&on).unwrap();
        assert!(
            json.contains("\"dns_filtering\":true"),
            "enabled flag must be persisted: {json}"
        );
        let back: AppSettings = serde_json::from_str(&json).unwrap();
        assert!(back.dns_filtering, "true must round-trip");

        let off_json = serde_json::to_string(&AppSettings::default()).unwrap();
        assert!(
            !off_json.contains("dns_filtering"),
            "an OFF flag must not appear in the signed JSON: {off_json}"
        );
        let back: AppSettings = serde_json::from_str(&off_json).unwrap();
        assert!(!back.dns_filtering);
    }

    /// settings.json as 1.4.56 wrote it: `settings` is the exact text it
    /// signed, every field in struct order, compact.
    fn written_by_1_4_56(path: &Path, settings: &str, key: &[u8]) -> String {
        let mac = compute_hmac(settings, key).unwrap();
        let file = format!(r#"{{"settings":{settings},"hmac":"{mac}"}}"#);
        fs::write(path, &file).unwrap();
        file
    }

    /// The crash-report switch is gone, its stored "yes" is not yet: 1.4.45 to
    /// 1.4.56 signed it into the file. Such a file still verifies, keeps every
    /// other setting, and is saved once without the key. With the field simply
    /// deleted from `AppSettings` this load quarantined the file and the user
    /// was back on the defaults.
    #[test]
    fn a_stored_crash_report_yes_goes_and_every_other_setting_stays() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        let key = rand::random::<[u8; 32]>().to_vec();
        written_by_1_4_56(
            &path,
            concat!(
                r#"{"autostart":true,"start_minimized":false,"killswitch_enabled":false,"#,
                r#""notifications_enabled":true,"auto_connect":true,"#,
                r#""preferred_server_id":"node-7","split_tunneling_enabled":true,"#,
                r#""split_tunnel_apps":["C:\\games\\x.exe"],"#,
                r#""custom_dns":["1.1.1.1"],"protocol":"wireguard","local_network_sharing":true,"#,
                r#""wireguard_port":"auto","wireguard_mtu":1380,"stealth_mode":true,"#,
                r#""quantum_protection":false,"crash_reports_enabled":true,"#,
                r#""file_logging_enabled":false,"lockdown_mode":false,"multi_hop_enabled":true,"#,
                r#""multi_hop_entry_node_id":"entry-1","multi_hop_exit_node_id":"exit-2"}"#
            ),
            &key,
        );
        let keys = WindowsKeys::new(KeyFile::Key(key), &[]);

        let Loaded::Saved(loaded) = load_at(&path, &keys).unwrap() else {
            panic!("the file was not kept: the user is back on the defaults");
        };
        assert_eq!(
            serde_json::to_string(&loaded).unwrap(),
            concat!(
                r#"{"autostart":true,"start_minimized":false,"killswitch_enabled":false,"#,
                r#""notifications_enabled":true,"auto_connect":true,"#,
                r#""preferred_server_id":"node-7","split_tunneling_enabled":true,"#,
                r#""split_tunnel_apps":["C:\\games\\x.exe"],"#,
                r#""custom_dns":["1.1.1.1"],"protocol":"wireguard","local_network_sharing":true,"#,
                r#""wireguard_port":"auto","wireguard_mtu":1380,"stealth_mode":true,"#,
                r#""quantum_protection":false,"file_logging_enabled":false,"lockdown_mode":false,"#,
                r#""multi_hop_enabled":true,"multi_hop_entry_node_id":"entry-1","#,
                r#""multi_hop_exit_node_id":"exit-2"}"#
            ),
            "every other setting is the user's own, and the choice is gone"
        );
        let saved = fs::read_to_string(&path).unwrap();
        assert!(!saved.contains("crash_reports"), "still stored: {saved}");

        // The next start verifies what was saved, and writes nothing more.
        assert!(
            matches!(load_at(&path, &keys).unwrap(), Loaded::Saved(s) if s.wireguard_mtu == 1380)
        );
        assert_eq!(fs::read_to_string(&path).unwrap(), saved, "saved once");
        assert!(names_in(dir.path(), "settings.json.tampered-").is_empty());
    }

    /// The other users, who never turned it on, have no such key in their
    /// file: it loads as it is, and nothing is written.
    #[test]
    fn a_file_without_the_crash_report_choice_is_not_touched() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        let key = rand::random::<[u8; 32]>().to_vec();
        let file = written_by_1_4_56(
            &path,
            concat!(
                r#"{"autostart":false,"start_minimized":false,"killswitch_enabled":true,"#,
                r#""notifications_enabled":true,"auto_connect":false,"preferred_server_id":null,"#,
                r#""split_tunneling_enabled":false,"split_tunnel_apps":[],"#,
                r#""custom_dns":null,"protocol":"wireguard","local_network_sharing":false,"#,
                r#""wireguard_port":"auto","wireguard_mtu":1280,"stealth_mode":false,"#,
                r#""quantum_protection":true,"lockdown_mode":true,"multi_hop_enabled":false,"#,
                r#""multi_hop_entry_node_id":null,"multi_hop_exit_node_id":null}"#
            ),
            &key,
        );
        let keys = WindowsKeys::new(KeyFile::Key(key), &[]);

        assert!(
            matches!(load_at(&path, &keys).unwrap(), Loaded::Saved(s) if s.wireguard_mtu == 1280)
        );
        assert_eq!(fs::read_to_string(&path).unwrap(), file);
    }

    /// MR-808: the on-device log is ON for a fresh install and for every
    /// file that predates the key (the behaviour every earlier build had), ON
    /// stays out of the signed JSON so those files keep verifying, and OFF —
    /// the user's choice — is written and round-trips.
    #[test]
    fn file_logging_defaults_on_absent_loads_on_and_off_round_trips() {
        assert!(AppSettings::default().file_logging_enabled);

        let before: AppSettings = serde_json::from_str(
            r#"{"autostart":false,"start_minimized":false,"killswitch_enabled":true,
               "notifications_enabled":true,"auto_connect":false,"preferred_server_id":null,
               "split_tunneling_enabled":false,"split_tunnel_apps":[],"custom_dns":null,
               "protocol":"wireguard","local_network_sharing":false,"wireguard_port":"auto",
               "wireguard_mtu":0,"stealth_mode":true,"quantum_protection":true,
               "crash_reports_enabled":true,"lockdown_mode":true,"multi_hop_enabled":false,
               "multi_hop_entry_node_id":null,"multi_hop_exit_node_id":null}"#,
        )
        .expect("a settings file from before the key still loads");
        assert!(before.file_logging_enabled, "absent loads as ON");
        assert!(before.stealth_mode, "other choices pass through");

        let on_json = serde_json::to_string(&AppSettings::default()).unwrap();
        assert!(
            !on_json.contains("file_logging_enabled"),
            "ON must stay out of the signed JSON so older files keep verifying: {on_json}"
        );

        let off = AppSettings {
            file_logging_enabled: false,
            ..AppSettings::default()
        };
        let json = serde_json::to_string(&off).unwrap();
        assert!(json.contains("\"file_logging_enabled\":false"), "{json}");
        assert!(
            !serde_json::from_str::<AppSettings>(&json)
                .unwrap()
                .file_logging_enabled,
            "OFF must survive a save and a load"
        );
        let legacy: LegacyAppSettingsV1 = serde_json::from_str(&json).unwrap();
        assert!(
            AppSettings::from(legacy).file_logging_enabled,
            "the pre-multi-hop shape never had the key: ON, like any old file"
        );
    }

    /// MR-808: a session keeps the log only on a verified ON. The defaults a
    /// load serves while it cannot verify the file say ON, and they are not
    /// the user's: an "off" must not be overridden by them.
    #[test]
    fn a_session_keeps_the_log_only_on_a_verified_on() {
        let on = AppSettings::default();
        let off = AppSettings {
            file_logging_enabled: false,
            ..AppSettings::default()
        };
        assert!(file_logging_for_session(Some(&on), true));
        assert!(!file_logging_for_session(Some(&off), true));
        assert!(
            !file_logging_for_session(Some(&on), false),
            "unverified defaults must not switch the log on"
        );
        assert!(!file_logging_for_session(None, false));
        // The load at launch says that of them.
        let source = include_str!("settings.rs");
        let load = &source[source.find("pub fn load_startup_settings(").unwrap()..];
        let load = &load[..load.find("Loaded::Quarantined").unwrap()];
        assert!(load.contains("Loaded::AdminOwned(settings)) => (Some(settings), false),"));
    }

    /// MR-808 (review F4): a quarantine resets every setting to its default
    /// except the log's "off", which the set-aside file keeps. A lost signing
    /// key must not switch a user's log back on.
    #[test]
    fn a_quarantine_keeps_the_logs_off_and_resets_everything_else() {
        use crate::utils::file_log::SavedChoice;
        let defaults = AppSettings::default();

        let (kept, own) = after_quarantine(defaults.clone(), SavedChoice::Off);
        assert!(!kept.file_logging_enabled, "the saved off is kept");
        assert!(own && !file_logging_for_session(Some(&kept), own));
        let reset = AppSettings {
            file_logging_enabled: true,
            ..kept
        };
        assert_eq!(
            serde_json::to_string(&reset).unwrap(),
            serde_json::to_string(&defaults).unwrap(),
            "every other setting is the quarantine's default"
        );

        let (on, own) = after_quarantine(defaults.clone(), SavedChoice::On);
        assert!(
            file_logging_for_session(Some(&on), own),
            "on, or no key: the default"
        );

        let (unknown, own) = after_quarantine(defaults, SavedChoice::Unknown);
        assert!(
            !file_logging_for_session(Some(&unknown), own),
            "a choice that could not be read leaves the session off"
        );
    }

    /// MR-808: the live gate follows every way the setting changes — a save
    /// (the Settings switch) and a reset.
    #[test]
    fn every_save_and_reset_applies_the_log_switch() {
        let source = include_str!("settings.rs").replace('\r', "");
        let body = |signature: &str| {
            let start = source.find(signature).expect(signature);
            let rest = &source[start..];
            rest[..rest.find("\n}\n").expect("end of fn")].to_string()
        };
        let save = body("fn save_settings_blocking(");
        let applied = save
            .find("file_log::apply(settings.file_logging_enabled)")
            .expect("a save no longer applies the log switch");
        assert!(save.find("save_settings_inner(").unwrap() < applied);
        assert!(body("pub async fn reset_settings(")
            .contains("file_log::apply(defaults.file_logging_enabled)"));
    }

    /// REGRESSION GUARD for the upgrade path: a settings.json signed by 1.4.42
    /// (the current shape WITHOUT `dns_filtering`) must still pass the PRIMARY
    /// HMAC check under this build. That file carries the multi-hop fields, so
    /// the `LegacyAppSettingsV1` fallback cannot rescue it — if the new field
    /// were re-serialized as `"dns_filtering":false` the signature would never
    /// match again and every upgrading install would be quarantined + reset.
    #[test]
    fn settings_signed_before_dns_filtering_still_verify_on_the_primary_check() {
        let key: &[u8] = b"unit-test-hmac-key-32-bytes-pad!";
        // What 1.4.42 serialized and signed: every field it knew, in struct
        // order, compact — the exact bytes `save_settings_inner` fed the MAC
        // (a `json!` literal would sort the keys and prove nothing).
        let v142_json = concat!(
            r#"{"autostart":true,"start_minimized":false,"killswitch_enabled":true,"#,
            r#""notifications_enabled":true,"auto_connect":false,"preferred_server_id":"node-7","#,
            r#""split_tunneling_enabled":true,"split_tunnel_apps":["C:\\games\\x.exe"],"#,
            r#""custom_dns":null,"protocol":"wireguard","local_network_sharing":false,"#,
            r#""wireguard_port":"auto","wireguard_mtu":0,"stealth_mode":false,"#,
            r#""quantum_protection":true,"lockdown_mode":true,"multi_hop_enabled":true,"#,
            r#""multi_hop_entry_node_id":"entry-1","multi_hop_exit_node_id":"exit-2"}"#
        )
        .to_string();
        let hmac = compute_hmac(&v142_json, key).unwrap();

        // The V1 fallback is NOT what saves this file (it drops multi-hop).
        let current: AppSettings = serde_json::from_str(&v142_json).unwrap();
        let v1: LegacyAppSettingsV1 = serde_json::to_value(&current)
            .and_then(serde_json::from_value)
            .unwrap();
        assert!(
            !verify_hmac(&serde_json::to_string(&v1).unwrap(), &hmac, key),
            "a multi-hop-era file is outside the V1 fallback's reach — the primary check must carry it"
        );

        // The primary check: re-serialization of the parsed struct must be
        // byte-identical to what 1.4.42 signed.
        let reserialized = serde_json::to_string(&current).unwrap();
        assert_eq!(
            reserialized, v142_json,
            "adding dns_filtering changed the signed bytes"
        );
        assert!(
            verify_hmac(&reserialized, &hmac, key),
            "a 1.4.42-signed settings file must verify unchanged on the primary check"
        );
        assert!(!current.dns_filtering);
        assert!(current.multi_hop_enabled, "user values pass through");
    }

    /// REVIEW-WIN-006: concurrent saves — the preferred-server mirror racing a
    /// user toggle — never fail, never leave a torn or foreign file, and leave
    /// no temp file behind. With the shared `settings.json.tmp` and no lock,
    /// writers truncated each other's temp file and lost renames.
    #[test]
    fn concurrent_saves_neither_fail_nor_tear_the_file() {
        // A fresh random key per run, leaked for the threads: a literal would be a
        // hard-coded cryptographic value to CodeQL, and these tests need no fixed one.
        let key: &'static [u8] = Box::leak(Box::new(rand::random::<[u8; 32]>()));
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        let writers: Vec<_> = (0..8)
            .map(|t| {
                let path = path.clone();
                std::thread::spawn(move || {
                    for i in 0..25 {
                        let settings = AppSettings {
                            preferred_server_id: Some(format!("node-{t}-{i}")),
                            ..AppSettings::default()
                        };
                        write_signed_settings(&path, &settings, |json| compute_hmac(json, key))
                            .expect("a concurrent save failed");
                    }
                })
            })
            .collect();
        for w in writers {
            w.join().unwrap();
        }

        let content = fs::read_to_string(&path).unwrap();
        let signed: SignedSettings = serde_json::from_str(&content).expect("a whole file");
        let json = serde_json::to_string(&signed.settings).unwrap();
        assert!(
            verify_hmac(&json, &signed.hmac, key),
            "torn or mismatched file"
        );
        assert!(signed
            .settings
            .preferred_server_id
            .is_some_and(|id| id.ends_with("-24")));
        let leftovers: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n != "settings.json")
            .collect();
        assert!(
            leftovers.is_empty(),
            "temp files left behind: {leftovers:?}"
        );
    }

    /// REVIEW-WIN2-011: the task the start-up repair creates is the toggle's
    /// own: elevated, at logon, the quoted path of this exe, under the name
    /// the uninstaller removes.
    #[test]
    fn the_launch_task_is_elevated_at_logon_with_a_quoted_path() {
        let args = launch_task_create_args(
            LAUNCH_TASK,
            std::path::Path::new(r"C:\Program Files\BirdoVPN\BirdoVPN.exe"),
        );
        assert_eq!(
            args,
            [
                "/Create",
                "/F",
                "/TN",
                "BirdoVPN Launch At Login",
                "/TR",
                r#""C:\Program Files\BirdoVPN\BirdoVPN.exe""#,
                "/SC",
                "ONLOGON",
                "/RL",
                "HIGHEST",
            ]
        );
        assert!(include_str!("../../nsis-hooks.nsh")
            .contains(r#"schtasks /Delete /F /TN "BirdoVPN Launch At Login""#));
        // Start-up puts it back whenever the setting is on.
        let main = include_str!("../main.rs");
        let repair = main
            .find("commands::settings::restore_launch_at_login_task()")
            .expect("start-up repairs the task");
        let gate = main[..repair]
            .rfind(".autostart")
            .expect("only with the setting on");
        assert!(repair - gate < 200, "the repair is gated on the setting");
    }

    /// What the start-up look does, and which of its steps ran.
    fn update_steps(
        exists: Result<bool, String>,
        create: Result<(), String>,
        set: Result<bool, String>,
    ) -> (Result<LaunchTask, String>, Vec<&'static str>) {
        let ran = std::cell::RefCell::new(Vec::new());
        let step = |name| ran.borrow_mut().push(name);
        let result = update_launch_task_with(
            || {
                step("exists");
                exists
            },
            || {
                step("create");
                create
            },
            || {
                step("set");
                set
            },
        );
        (result, ran.into_inner())
    }

    /// The start-up look sets the settings of every launch task: of one that
    /// is there already and of one it makes.
    #[test]
    fn a_start_sets_the_settings_of_the_launch_task() {
        let no = || Err::<(), String>("no".into());
        let (result, ran) = update_steps(Ok(true), no(), Ok(true));
        assert_eq!(result, Ok(LaunchTask::Updated));
        assert_eq!(ran, ["exists", "set"], "it is not made again");
        let (result, ran) = update_steps(Ok(true), no(), Ok(false));
        assert_eq!(result, Ok(LaunchTask::AsWanted));
        assert_eq!(ran, ["exists", "set"]);
        let (result, ran) = update_steps(Ok(false), Ok(()), Ok(true));
        assert_eq!(result, Ok(LaunchTask::Created));
        assert_eq!(ran, ["exists", "create", "set"]);

        // What fails is said, and does not cost the task.
        for there in [true, false] {
            let (result, _) = update_steps(Ok(there), Ok(()), Err("x".into()));
            assert_eq!(result, Ok(LaunchTask::NotUpdated("x".into())));
        }
        let (result, ran) = update_steps(Err("x".into()), Ok(()), Ok(true));
        assert_eq!(result, Err("x".into()));
        assert_eq!(ran, ["exists"]);
        let (result, ran) = update_steps(Ok(false), no(), Ok(true));
        assert_eq!(result, Err("no".into()));
        assert_eq!(ran, ["exists", "create"]);
    }

    /// The Windows half, read as text, because it runs only there. The three
    /// settings are compared before anything is written, each one is set, and
    /// they are read back before and after the write, which is an update of a
    /// task that is there. The toggle and the start-up look both set them,
    /// within the time limit of a `schtasks` call, and only the toggle takes
    /// the task away.
    #[test]
    fn three_settings_of_the_launch_task_change_and_nothing_else() {
        let source = include_str!("settings.rs").replace('\r', "");
        let of = |name: &str| {
            let from = source.find(&format!("fn {name}")).expect(name);
            let rest = &source[from..];
            rest[..rest.find("\n}\n").expect(name)].to_string()
        };
        let set = of("set_launch_settings_here(");
        let mut last = 0;
        for step in [
            "if read_launch_settings(&settings)? == wanted {",
            "settings.SetDisallowStartIfOnBatteries((!wanted.starts_on_battery).into())?;",
            "settings.SetStopIfGoingOnBatteries((!wanted.stays_on_battery).into())?;",
            "settings.SetExecutionTimeLimit(&BSTR::from(wanted.time_limit.as_str()))?;",
            "check(&settings)?;",
            "definition.Principal()?.LogonType(&mut logon)?;",
            "folder.RegisterTaskDefinition(",
            "TASK_UPDATE.0,",
            "check(&folder.GetTask(&name)?.Definition()?.Settings()?)?;",
        ] {
            let at = set.find(step).expect(step);
            assert!(last < at, "{step}");
            last = at;
        }
        assert_eq!(set.matches("settings.Set").count(), 3);

        // The settings lock is held meanwhile: no call without a time limit.
        let limited = r#"run_on_helper_for("birdo-launch-task", SCHTASKS_LIMIT, move || {"#;
        assert!(of("on_com_thread<").contains(limited));
        assert!(of("set_launch_settings(").contains("on_com_thread(move || "));

        let update = of("update_launch_task(");
        assert!(update.contains("|| launch_task_exists(name),"));
        for way in [update, of("make_launch_task(")] {
            assert!(way.contains("|| set_launch_settings(name),"));
        }
        let toggle = of("set_autostart_windows(");
        assert!(toggle.contains("= make_launch_task(LAUNCH_TASK, &this_exe()?)? {"));
        let start = of("restore_launch_at_login_task(");
        assert!(start.contains("update_launch_task(LAUNCH_TASK, &exe)"));
        let own = &source[..source.find("\n#[cfg(test)]\nmod tests {").expect("tests")];
        assert_eq!(own.matches("\"/Delete\"").count(), 1);
        assert!(toggle.contains("\"/Delete\""));
    }

    #[test]
    fn the_launch_task_runs_on_battery_power_and_without_a_time_limit() {
        let wanted = LaunchSettings::wanted();
        assert!(wanted.starts_on_battery && wanted.stays_on_battery);
        assert_eq!(wanted.time_limit, "PT0S");
    }

    /// MR-2513: settings.json keeps the country of the server the user chose
    /// (what tray Quick Connect stays in), and the account boundary forgets
    /// it with the server. A file without it, which every earlier build
    /// wrote, re-serializes to the same bytes, so its HMAC still verifies.
    #[test]
    fn the_users_server_country_is_kept_and_forgotten_with_the_server() {
        // The struct's own bytes, field order and all: a `Value` sorts its keys.
        let before = serde_json::to_string(&AppSettings::default()).unwrap();
        let reread: AppSettings = serde_json::from_str(&before).unwrap();
        assert_eq!(serde_json::to_string(&reread).unwrap(), before);
        assert!(!before.contains("preferred_server_country"));

        let mut json: serde_json::Value = serde_json::from_str(&before).unwrap();
        json["preferred_server_id"] = serde_json::json!("de-fra");
        json["preferred_server_country"] = serde_json::json!("DE");
        let mut settings: AppSettings = serde_json::from_value(json).unwrap();
        let saved = serde_json::to_value(&settings).unwrap();
        assert_eq!(saved["preferred_server_country"], "DE");

        assert!(forget_account_choices(&mut settings));
        let saved = serde_json::to_value(&settings).unwrap();
        assert_eq!(saved.get("preferred_server_country"), None);
        assert_eq!(saved["preferred_server_id"], serde_json::Value::Null);
    }

    /// REVIEW-WIN-007 / REVIEW-WIN2-023: an account boundary forgets the
    /// account's server and its Multi-Hop route — what tray Quick Connect
    /// dials — and nothing else on the machine.
    #[test]
    fn signing_out_forgets_the_accounts_server_only() {
        let mut settings = AppSettings {
            preferred_server_id: Some("node-7".into()),
            multi_hop_enabled: true,
            multi_hop_entry_node_id: Some("ch-1".into()),
            multi_hop_exit_node_id: Some("is-1".into()),
            custom_dns: Some(vec!["9.9.9.9".into()]),
            local_network_sharing: true,
            ..AppSettings::default()
        };
        assert!(forget_account_choices(&mut settings));
        assert_eq!(settings.preferred_server_id, None);
        assert!(!settings.multi_hop_enabled);
        assert_eq!(settings.multi_hop_entry_node_id, None);
        assert_eq!(settings.multi_hop_exit_node_id, None);
        assert_eq!(settings.custom_dns, Some(vec!["9.9.9.9".to_string()]));
        assert!(settings.local_network_sharing);
        // Nothing to forget: nothing to write.
        assert!(!forget_account_choices(&mut settings));

        // Each of them alone is still the account's.
        for (choice, value) in [
            ("preferred_server_id", serde_json::json!("node-7")),
            ("preferred_server_country", serde_json::json!("DE")),
            ("multi_hop_entry_node_id", serde_json::json!("ch-1")),
            ("multi_hop_exit_node_id", serde_json::json!("is-1")),
            ("multi_hop_enabled", serde_json::json!(true)),
        ] {
            let mut json = serde_json::to_value(AppSettings::default()).unwrap();
            json[choice] = value;
            let mut settings: AppSettings = serde_json::from_value(json).unwrap();
            assert!(forget_account_choices(&mut settings), "{choice}");
        }
    }

    /// REVIEW-WIN2-023: the account-boundary read-modify-write holds the
    /// settings lock across the load, whose migrations save — so the lock
    /// must let the same thread save inside it, and keep every other writer
    /// out until the whole read-modify-write is done.
    #[test]
    fn a_read_modify_write_holds_the_settings_lock_throughout() {
        // A fresh random key per run, leaked for the threads: a literal would be a
        // hard-coded cryptographic value to CodeQL, and these tests need no fixed one.
        let key: &'static [u8] = Box::leak(Box::new(rand::random::<[u8; 32]>()));
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        let sign = |json: &str| compute_hmac(json, key);

        let held = SETTINGS_WRITE.lock();
        // The same thread saves inside it (a migration during the load).
        write_signed_settings(&path, &AppSettings::default(), sign)
            .expect("a nested save deadlocked or failed");

        // Another writer waits for the whole read-modify-write.
        let other = {
            let path = path.clone();
            std::thread::spawn(move || {
                let settings = AppSettings {
                    preferred_server_id: Some("mirrored".into()),
                    ..AppSettings::default()
                };
                write_signed_settings(&path, &settings, |json| compute_hmac(json, key)).unwrap();
            })
        };
        std::thread::sleep(std::time::Duration::from_millis(50));
        assert!(
            !other.is_finished(),
            "a writer got in mid read-modify-write"
        );
        drop(held);
        other.join().unwrap();
    }

    /// P1-dk-blocking-io-on-async-runtime: a settings command's synchronous
    /// work does not hold the async runtime. On a one-thread runtime the work
    /// below finishes only if another task on that runtime runs while it
    /// waits, which it cannot when the work runs inline on that one thread.
    #[tokio::test(flavor = "current_thread")]
    async fn settings_work_does_not_hold_the_async_runtime() {
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let work = off_the_runtime(move || {
            rx.recv_timeout(std::time::Duration::from_secs(5))
                .map_err(|e| IpcError::unknown(e.to_string()))
        });
        let other_task = async move {
            tokio::task::yield_now().await;
            let _ = tx.send(());
        };
        let (done, ()) = tokio::join!(work, other_task);
        assert_eq!(done, Ok(()), "the runtime was held while the work waited");
    }

    /// MR-692: the save itself (not only the revert) never replaces a file it
    /// cannot verify — the UI's copy of such a file is the defaults
    /// `get_settings` served — and neither do the two read-modify-write
    /// commands. A verified file, no file yet, or one that does not parse
    /// at all is saved over as before.
    #[test]
    fn a_save_never_replaces_a_file_it_cannot_verify() {
        assert!(may_save_over(Ok(Loaded::Unverified(AppSettings::default()))).is_err());
        assert_eq!(
            may_save_over(Ok(Loaded::Saved(AppSettings::default()))),
            Ok(())
        );
        assert_eq!(
            may_save_over(Err(LoadError::Unparseable(
                "Failed to parse settings".into()
            ))),
            Ok(()),
            "a file that does not parse has nothing to lose"
        );
        assert!(verified(Loaded::Unverified(AppSettings::default())).is_err());

        // A Windows checkout has CRLF endings (core.autocrlf).
        let source = include_str!("settings.rs").replace('\r', "");
        let body = |signature: &str| {
            let start = source.find(signature).expect(signature);
            let rest = &source[start..];
            rest[..rest.find("\n}\n").expect("end of fn")].to_string()
        };
        let save = body("fn save_settings_blocking(");
        let check = save
            .find("may_save_over(load_settings(app))?;")
            .expect("the check");
        assert!(check < save.find("save_settings_inner(").unwrap());
        let autostart = body("fn set_autostart_blocking(");
        let read = autostart
            .find("verified(load_settings(app)?)?")
            .expect("the read");
        assert!(read < autostart.find("apply_autostart(app, enabled)").unwrap());
    }

    /// Review of #222 (P2): the refusal carries its own code, so the UI can
    /// say what happened and offer a reset instead of "please try again".
    #[test]
    fn a_refused_save_says_the_file_could_not_be_verified() {
        let refusal =
            may_save_over(Ok(Loaded::Unverified(AppSettings::default()))).expect_err("refused");
        assert_eq!(refusal.code, IpcErrorCode::SettingsUnverified);
        assert_eq!(
            verified(Loaded::Unverified(AppSettings::default()))
                .expect_err("refused")
                .code,
            IpcErrorCode::SettingsUnverified
        );
        // Anything else that stops a save is not that.
        let unreadable = may_save_over(Err(LoadError::Unreadable("busy".into())));
        assert_eq!(unreadable.expect_err("refused").code, IpcErrorCode::Unknown);
    }

    fn names_in(dir: &Path, prefix: &str) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with(prefix))
            .collect();
        names.sort();
        names
    }

    /// The reset keeps the unverifiable file on disk, and tolerates none.
    /// Round 3 of the review (P3.1): a second reset (or quarantine) keeps the
    /// first copy — a fixed aside name was replaced by the next one.
    #[test]
    fn every_reset_and_quarantine_keeps_its_own_copy() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        for round in ["first", "second"] {
            fs::write(&path, round).unwrap();
            assert!(set_aside(&path, "unverified").unwrap().is_some());
            assert!(!path.exists());
        }
        let kept = names_in(dir.path(), "settings.json.unverified-");
        assert_eq!(kept.len(), 2, "{kept:?}");
        let contents: Vec<String> = kept
            .iter()
            .map(|n| fs::read_to_string(dir.path().join(n)).unwrap())
            .collect();
        assert!(contents.contains(&"first".to_string()));
        assert_eq!(
            set_aside(&path, "unverified"),
            Ok(None),
            "nothing to set aside is fine"
        );

        for round in ["one", "two"] {
            fs::write(&path, round).unwrap();
            let _ = no_verifying_key(&path, round, false, &SignsNothing);
        }
        assert_eq!(names_in(dir.path(), "settings.json.tampered-").len(), 2);
    }

    /// Round 3 of the review (P3.1): the reset re-checks under the settings
    /// lock and resets only a file that still cannot be verified.
    #[test]
    fn a_reset_goes_ahead_only_over_a_file_that_still_cannot_be_verified() {
        assert_eq!(
            resettable(Ok(Loaded::Unverified(AppSettings::default()))),
            Ok(true)
        );
        assert_eq!(
            resettable(Ok(Loaded::Saved(AppSettings::default()))),
            Ok(false),
            "the key came back: nothing to reset"
        );
        assert!(resettable(Err(LoadError::Unreadable("busy".into()))).is_err());

        let source = include_str!("settings.rs").replace('\r', "");
        let reset = &source[source.find("pub async fn reset_settings(").unwrap()..];
        let reset = &reset[..reset.find("\n}\n").unwrap()];
        let load = reset.find("let loaded = load_settings(&app);").unwrap();
        let check = reset.find("resettable(loaded)?").unwrap();
        assert!(reset.find("SETTINGS_WRITE.lock()").unwrap() < load);
        assert!(load < check);
        assert!(check < reset.find("reset_over(&path, quarantined,").unwrap());
        assert!(reset.contains("apply_autostart(&app, defaults.autostart)"));
    }

    /// Round 4 of the review (P3-7): a reset whose re-check quarantined the
    /// file (its key gone for good) is reported as a reset, not as "nothing
    /// was reset"; and a reset whose save fails puts the file back.
    #[test]
    fn a_reset_reports_what_happened_and_undoes_a_failed_save() {
        assert_eq!(
            resettable(Ok(Loaded::Quarantined(AppSettings::default()))),
            Ok(true),
            "the re-check's quarantine is a reset"
        );

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        fs::write(&path, "the user's settings").unwrap();
        let failed = reset_over(&path, false, || Err("disk full".into()));
        assert!(failed.is_err());
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            "the user's settings",
            "a failed reset leaves the file where it was"
        );
        assert!(names_in(dir.path(), "settings.json.unverified-").is_empty());

        let saved = reset_over(&path, false, || {
            fs::write(&path, "defaults").map_err(|e| e.to_string())
        });
        assert_eq!(saved, Ok(()));
        assert_eq!(fs::read_to_string(&path).unwrap(), "defaults");
        assert_eq!(names_in(dir.path(), "settings.json.unverified-").len(), 1);

        // MR-1956: the re-check's quarantine set the user's file aside as
        // tampered and saved the defaults with the log off in its place.
        // That file is not set aside again: a failed save leaves it, and
        // says the user's file was set aside; a save replaces it.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        fs::write(&path, "the quarantine's defaults, log off").unwrap();
        let failed = reset_over(&path, true, || Err("disk full".into())).unwrap_err();
        assert!(
            failed.message.contains("was set aside"),
            "{}",
            failed.message
        );
        assert!(!failed.message.contains("not reset"), "{}", failed.message);
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            "the quarantine's defaults, log off"
        );
        let saved = reset_over(&path, true, || {
            fs::write(&path, "defaults").map_err(|e| e.to_string())
        });
        assert_eq!(saved, Ok(()));
        assert_eq!(fs::read_to_string(&path).unwrap(), "defaults");
        assert!(
            names_in(dir.path(), "settings.json.unverified-").is_empty(),
            "no machine-written copy beside the tampered one"
        );
    }

    /// Round 5 of the review (N2): the UI is never handed the defaults that
    /// stand in for a file that cannot be verified; a verified file, and the
    /// defaults a quarantine saved, it is.
    #[test]
    fn the_ui_is_not_handed_an_unverifiable_files_stand_in_defaults() {
        let real = AppSettings {
            killswitch_enabled: false,
            ..AppSettings::default()
        };
        assert_eq!(
            settings_for_the_ui(Ok(Loaded::Unverified(AppSettings::default())))
                .unwrap_err()
                .code,
            IpcErrorCode::SettingsUnverified
        );
        assert!(
            !settings_for_the_ui(Ok(Loaded::Saved(real)))
                .unwrap()
                .killswitch_enabled,
            "a verified file is answered as it is"
        );
        assert!(settings_for_the_ui(Ok(Loaded::Quarantined(AppSettings::default()))).is_ok());
        assert!(settings_for_the_ui(Err(LoadError::Unreadable("busy".into()))).is_err());

        let source = include_str!("settings.rs").replace('\r', "");
        let command = &source[source.find("pub async fn get_settings(").unwrap()..];
        let command = &command[..command.find("\n}\n").unwrap()];
        assert!(command.contains("settings_for_the_ui(load_settings(&app))"));
    }

    /// AUD-DOC-18: a live reapply refuses a file that cannot be verified right
    /// now; it rebuilt the session on the file's stand-in defaults and
    /// reported Applied. A verified file, and a quarantine's defaults (what
    /// is saved now), it applies; a file that cannot be read it refuses.
    #[test]
    fn a_reapply_refuses_an_unverifiable_files_stand_in_defaults() {
        let refused = settings_to_reapply(Ok(Loaded::Unverified(AppSettings::default())));
        assert_eq!(refused.unwrap_err().code, IpcErrorCode::SettingsUnverified);
        assert!(settings_to_reapply(Ok(Loaded::Saved(AppSettings::default()))).is_ok());
        assert!(settings_to_reapply(Ok(Loaded::Quarantined(AppSettings::default()))).is_ok());
        assert!(settings_to_reapply(Err(LoadError::Unreadable("busy".into()))).is_err());
    }

    /// Round 6 of the review (P2-1): the UI's read refuses an unverifiable
    /// file, Rust's read gives the defaults the session runs on — post-quantum
    /// and Windows lockdown ON. That no Rust code reads through the UI's is
    /// clippy's to enforce (clippy.toml `disallowed-methods`; see
    /// [`clippy_disallows_get_settings`]).
    #[test]
    fn rust_reads_an_unverifiable_files_defaults() {
        let unverifiable = || Ok(Loaded::Unverified(AppSettings::default()));
        assert!(settings_for_the_ui(unverifiable()).is_err());
        let rust = settings_for_rust(unverifiable()).unwrap();
        assert!(rust.quantum_protection, "post-quantum stays on");
        assert_eq!(
            rust.lockdown_mode,
            cfg!(target_os = "windows"),
            "lockdown as default"
        );
        assert!(settings_for_rust(Err(LoadError::Unreadable("busy".into()))).is_err());

        // AUD-DOC-18 (review of #446): the connect path's read gives the same
        // defaults and says they are not the file's (no snapshot).
        let own = |loaded| session_settings(loaded).map(|(_, files)| files);
        let defaults = AppSettings::default;
        assert_eq!(own(unverifiable()), Ok(false));
        assert_eq!(own(Ok(Loaded::Saved(defaults()))), Ok(true));
        assert_eq!(own(Ok(Loaded::Quarantined(defaults()))), Ok(true));
        assert!(own(Err(LoadError::Unreadable("busy".into()))).is_err());
        let (session, _) = session_settings(unverifiable()).unwrap();
        assert!(session.quantum_protection, "post-quantum stays on");
    }

    /// Settings that are root's, at a start that is not root: the UI's read, a
    /// save, a live reapply and a reset are each refused with a code of their
    /// own, Rust runs on the defaults and says they are not the file's, and
    /// the log stays off (MR-808: its default is on, and the choice in the
    /// file is not known).
    #[test]
    fn settings_that_are_roots_are_never_shown_or_saved_as_ours() {
        let roots = || Ok(Loaded::AdminOwned(AppSettings::default()));
        let code = IpcErrorCode::SettingsAdminOwned;
        assert_eq!(settings_for_the_ui(roots()).unwrap_err().code, code);
        assert_eq!(may_save_over(roots()).unwrap_err().code, code);
        assert_eq!(settings_to_reapply(roots()).unwrap_err().code, code);
        assert_eq!(resettable(roots()).unwrap_err().code, code);
        assert!(!code.retryable(), "the same start meets the same folder");

        let (session, own) = session_settings(roots()).unwrap();
        assert_secure_defaults(&session);
        assert!(!own, "the defaults are not the file's");
        assert!(!file_logging_for_session(Some(&session), own));
    }

    /// Follow-up 5 to the review of #222: no Rust code reads through the UI's
    /// read. A source scan for `get_settings(` stood here, and missed an
    /// alias, a fn value, a macro's call and any caller in this file; clippy
    /// resolves the path (clippy.toml `disallowed-methods`) and the required
    /// lint job denies its warning.
    ///
    /// This reference is the canary: clippy skips a configured path that does
    /// not resolve without a word, and the expectation then goes unfulfilled,
    /// which fails the lint job. The test target is compiled into both crates
    /// the module tree is part of (the library and main.rs), so it checks both
    /// entries; `ipc_handler` in main.rs checks the binary's again.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "the canary that keeps the clippy.toml entry live"
    )]
    fn clippy_disallows_get_settings() {
        let _ui_read = get_settings;
    }

    /// Round 5 of the review (N5): when the re-check's own load quarantined
    /// the file and the defaults then cannot be saved, the error says the
    /// file was set aside: the reset did not leave things as they were.
    #[test]
    fn a_failed_save_after_the_quarantine_says_the_file_was_set_aside() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        // The quarantine already moved it: nothing is at `path`.
        let failed = reset_over(&path, true, || Err("disk full".into())).unwrap_err();
        assert!(
            failed.message.contains("was set aside"),
            "{}",
            failed.message
        );
        assert!(!failed.message.contains("not reset"), "{}", failed.message);

        // With no file and no quarantine, nothing was moved: "not reset".
        let failed = reset_over(&path, false, || Err("disk full".into())).unwrap_err();
        assert!(failed.message.contains("not reset"), "{}", failed.message);
    }

    /// Review of #222 (P3.7): a settings file that could not be READ is not
    /// saved over, unlike one that was read and does not parse. The read
    /// failure is usually transient (a scanner holding the file) and the
    /// file behind it is the user's.
    #[test]
    fn a_save_never_replaces_a_file_it_could_not_read() {
        let unreadable = may_save_over(Err(LoadError::Unreadable(
            "Failed to read settings: The process cannot access the file because it is being \
             used by another process. (os error 32)"
                .into(),
        )));
        assert!(
            unreadable.is_err(),
            "a sharing violation is not an empty file"
        );
        assert!(may_save_over(Err(LoadError::Other("no config dir".into()))).is_err());
        assert_eq!(
            may_save_over(Err(LoadError::Unparseable(
                "Failed to parse settings".into()
            ))),
            Ok(())
        );
    }

    /// Review of #222 (P2): the credential store answers "no key" and the
    /// key file is gone or not a key. That key is lost for good, so the file
    /// is quarantined and the defaults load as saved — it used to stay
    /// unverified on every load, and every save was refused for ever.
    #[test]
    fn a_lost_key_quarantines_the_file_instead_of_refusing_every_save() {
        assert!(!key_may_still_exist(&Ok(None), &KeyFile::Missing));

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        let content = r#"{"settings":{},"hmac":"00"}"#;
        fs::write(&path, content).unwrap();
        let loaded = no_verifying_key(&path, content, false, &SignsNothing);
        assert!(
            matches!(loaded, Loaded::Quarantined(_)),
            "quarantined, and so said"
        );
        assert_eq!(may_save_over(Ok(loaded)), Ok(()), "saves may go ahead");
        assert!(!path.exists());
        assert_eq!(
            names_in(dir.path(), "settings.json.tampered-").len(),
            1,
            "kept, not deleted"
        );
    }

    /// MR-1956 (MR-808 mid-session): the signing key vanishes while the app
    /// runs, and the next load quarantines a file that says the log is off.
    /// The "off" is saved with the defaults, as the start-up quarantine does;
    /// it used to leave no file, so the next launch read the log as on. The
    /// choice comes from the bytes the load read, never a second read.
    #[test]
    fn a_mid_session_quarantine_keeps_a_saved_logs_off() {
        use crate::utils::file_log::{saved_choice, SavedChoice};
        // The key that is now gone, and the one the defaults are signed by.
        let gone: [u8; 32] = rand::random();
        let fresh: [u8; 32] = rand::random();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        let users = AppSettings {
            file_logging_enabled: false,
            killswitch_enabled: false,
            stealth_mode: true,
            autostart: true,
            wireguard_mtu: 1280,
            ..AppSettings::default()
        };
        write_signed_settings(&path, &users, |json| compute_hmac(json, &gone)).unwrap();
        // What the load read, and what `no_verifying_key` takes the choice
        // from.
        let original = fs::read_to_string(&path).unwrap();
        let saved = saved_choice(Ok(original.clone()));
        assert_eq!(saved, SavedChoice::Off);

        let keys = WindowsKeys::new(KeyFile::Key(fresh.to_vec()), &[]);
        let Loaded::Quarantined(kept) = quarantine(&path, saved, &keys) else {
            panic!("the file was set aside");
        };
        assert!(!kept.file_logging_enabled, "the saved off is kept");

        // A new settings file, signed, with the log off and the rest at its
        // defaults; the user's file is kept aside, as it was.
        let written = fs::read_to_string(&path).expect("the defaults are saved");
        assert_eq!(
            saved_choice(Ok(written.clone())),
            SavedChoice::Off,
            "the next launch reads the log as off"
        );
        let signed: SignedSettings = serde_json::from_str(&written).unwrap();
        assert!(verify_hmac(
            &serde_json::to_string(&signed.settings).unwrap(),
            &signed.hmac,
            &fresh
        ));
        // MR-2004: and recorded as what the file holds, like any save.
        assert_eq!(keys.ledger.borrow().0, [signed.hmac.as_str()]);
        let reset = AppSettings {
            file_logging_enabled: true,
            ..signed.settings
        };
        assert_eq!(
            serde_json::to_string(&reset).unwrap(),
            serde_json::to_string(&AppSettings::default()).unwrap(),
            "every other setting is the quarantine's default"
        );
        let aside = names_in(dir.path(), "settings.json.tampered-");
        assert_eq!(aside.len(), 1);
        assert_eq!(
            fs::read_to_string(dir.path().join(&aside[0])).unwrap(),
            original
        );

        // A file that says on (no key: the default) leaves no file behind,
        // which reads as the default.
        write_signed_settings(&path, &AppSettings::default(), |json| {
            compute_hmac(json, &gone)
        })
        .unwrap();
        let said_on = saved_choice(Ok(fs::read_to_string(&path).unwrap()));
        let untouched = WindowsKeys::new(KeyFile::Key(fresh.to_vec()), &[]);
        let Loaded::Quarantined(on) = quarantine(&path, said_on, &untouched) else {
            panic!("the file was set aside");
        };
        assert!(on.file_logging_enabled);
        assert!(!path.exists(), "nothing is saved");
        assert_eq!(*untouched.ledger.borrow(), MacLedger::default());

        // The load's quarantine is this one, signed like any save. The
        // choice is taken from the bytes the load already read (MR-1956): a
        // second read that a brief lock failed said Unknown and lost the off.
        let source = include_str!("settings.rs").replace('\r', "");
        let body = |signature: &str| {
            let start = source.find(signature).expect(signature);
            let rest = &source[start..];
            rest[..rest.find("\n}\n").expect("end of fn")].to_string()
        };
        let load = body("fn no_verifying_key(");
        let choice = load
            .find("let saved = crate::utils::file_log::saved_choice(Ok(content.to_owned()));")
            .expect("the choice from the bytes the load read");
        let quarantined = load.find("quarantine(path, saved,").unwrap();
        assert!(choice < quarantined);
        assert!(load[quarantined..].starts_with("quarantine(path, saved, keys)"));
        assert!(!body("fn quarantine(").contains("read_to_string"));
        // ...and the load hands it the keys every save uses.
        let at = body("fn load_at(");
        for call in at.split("no_verifying_key(").skip(1) {
            let args = &call[..call.find("))").expect("end of the call")];
            let last = args.rsplit(',').map(str::trim).find(|a| !a.is_empty());
            assert_eq!(last, Some("keys"), "{args}");
        }
    }

    /// AUD-DOC-17: a quarantine whose move failed (a scanner holding the file
    /// open) set nothing aside, so the load reads Unverified: nothing is saved
    /// over the file, and a reset sets it aside itself first, or fails
    /// without saving and without saying it was set aside. It used to read
    /// as Quarantined: the reset wrote the defaults over the user's file, and
    /// a failed save said it had been set aside (`reset_settings`).
    #[cfg(windows)]
    #[test]
    fn a_quarantine_that_could_not_move_the_file_sets_nothing_aside() {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_SHARE_READ: u32 = 1;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        fs::write(&path, "the user's settings").unwrap();
        // Held open without FILE_SHARE_DELETE, as a scanner may: no rename.
        let held = fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(&path)
            .unwrap();

        let loaded = no_verifying_key(&path, "the user's settings", false, &SignsNothing);
        let quarantined = matches!(loaded, Loaded::Quarantined(_));
        assert!(!quarantined, "read as set aside, but nothing was");
        assert!(matches!(loaded, Loaded::Unverified(_)));
        assert!(names_in(dir.path(), "settings.json.tampered-").is_empty());
        assert!(may_save_over(Ok(loaded)).is_err(), "saved over it");

        // The reset over it, as `reset_settings` makes it: the move it tries
        // first fails while the file is held, and nothing is saved.
        let failed = reset_over(&path, quarantined, || panic!("saved over the file"));
        let failed = failed.unwrap_err();
        assert!(!failed.message.contains("was set aside"), "{failed:?}");
        drop(held);
        assert_eq!(fs::read_to_string(&path).unwrap(), "the user's settings");
    }

    /// The same on Linux and macOS: a file that cannot be moved aside is not
    /// saved over. The user's settings would be gone, with no copy.
    #[cfg(unix)]
    #[test]
    fn a_reset_that_cannot_move_the_file_aside_saves_nothing() {
        use std::os::unix::fs::PermissionsExt;
        // SAFETY: geteuid has no preconditions and cannot fail.
        if unsafe { libc::geteuid() } == 0 {
            return; // no mode keeps root out
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        fs::write(&path, "the user's settings").unwrap();
        let set_mode = |mode| {
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(mode)).unwrap();
        };
        set_mode(0o500);
        let mut saved = false;
        let failed = reset_over(&path, false, || {
            saved = true;
            Ok(())
        });
        set_mode(0o700);
        assert!(failed.is_err() && !saved, "saved over it: {failed:?}");
        assert_eq!(fs::read_to_string(&path).unwrap(), "the user's settings");
    }

    /// The other side: while a key source cannot be read right now, the key
    /// may be in it. Nothing is touched, and saves wait (`settings_unverified`).
    #[test]
    fn a_key_that_may_still_exist_leaves_the_file_alone() {
        assert!(key_may_still_exist(
            &Err("store locked".into()),
            &KeyFile::Missing
        ));
        assert!(key_may_still_exist(&Ok(None), &KeyFile::Unreadable));
        assert!(!key_may_still_exist(&Ok(Some(vec![1])), &KeyFile::Missing));

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        fs::write(&path, "{}").unwrap();
        assert!(matches!(
            no_verifying_key(&path, "{}", true, &SignsNothing),
            Loaded::Unverified(_)
        ));
        assert!(path.exists());
    }

    /// A key file that is absent or not a key holds no key; one that cannot
    /// be read may.
    #[test]
    fn the_key_file_is_read_as_key_missing_or_unreadable() {
        let dir = tempfile::tempdir().unwrap();
        let settings = dir.path().join("settings.json");
        let key = dir.path().join("settings_hmac.key");
        assert_eq!(read_key_file(&settings), KeyFile::Missing);
        fs::write(&key, "not hex at all").unwrap();
        assert_eq!(read_key_file(&settings), KeyFile::Missing);
        fs::write(&key, "0a0b").unwrap();
        assert_eq!(read_key_file(&settings), KeyFile::Key(vec![10, 11]));
        // A directory in its place: there, and not readable as a file.
        fs::remove_file(&key).unwrap();
        fs::create_dir(&key).unwrap();
        assert_eq!(read_key_file(&settings), KeyFile::Unreadable);
    }

    /// Review of #222 (P3.8): the async Rust callers of the settings file do
    /// their I/O on the blocking pool too — the kill switch's `arm`, the
    /// account-boundary clear, the reapply's revert. (main.rs reads the
    /// settings synchronously in `setup`, on the main thread before the
    /// runtime serves anything, and stays so.)
    #[test]
    fn the_async_callers_load_and_save_off_the_runtime() {
        // A Windows checkout has CRLF endings (core.autocrlf).
        let source = include_str!("settings.rs").replace('\r', "");
        for helper in [
            "pub(crate) async fn load_settings_off_runtime(",
            "pub(crate) async fn load_session_settings_off_runtime(",
            "pub(crate) async fn clear_account_choices(",
            "pub(crate) async fn restore_tunnel_settings(",
        ] {
            let body = &source[source.find(helper).expect(helper)..];
            let body = &body[..body.find("\n}\n").expect("end of fn")];
            assert!(
                body.contains("tokio::task::spawn_blocking(move ||"),
                "{helper}"
            );
        }
        for (file, call) in [
            (
                include_str!("auth.rs"),
                "settings::clear_account_choices(&app).await",
            ),
            (
                include_str!("session.rs"),
                "settings::clear_account_choices(app).await",
            ),
            (
                include_str!("vpn.rs"),
                "restore_tunnel_settings(self.app, previous, &self.attempted)",
            ),
            (
                include_str!("killswitch.rs"),
                "load_settings_off_runtime(app)",
            ),
        ] {
            assert!(file.contains(call), "{call}");
        }
    }

    /// Round 3 of the review (P2-2): how a failed read maps. A settings.json
    /// that is not UTF-8 fails `read_to_string` with InvalidData; it is a file
    /// that does not parse, and a save may replace it. Before, every read
    /// error was Unreadable, and such a file could never be saved again.
    #[test]
    fn a_settings_file_that_is_not_utf8_does_not_parse_rather_than_cannot_be_read() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        fs::write(&path, [0xFF, 0xFE, 0x00, 0x7B]).unwrap();
        let error = fs::read_to_string(&path).expect_err("not UTF-8");
        let mapped = read_error(error);
        assert!(matches!(mapped, LoadError::Unparseable(_)), "{mapped:?}");
        assert_eq!(may_save_over(Err(mapped)), Ok(()), "a save may replace it");

        let denied = read_error(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
        assert!(matches!(denied, LoadError::Unreadable(_)), "{denied:?}");
        assert!(may_save_over(Err(denied)).is_err());
        assert!(matches!(
            read_error(std::io::Error::other("sharing violation")),
            LoadError::Unreadable(_)
        ));
    }

    /// Every settings IPC command runs its work through `off_the_runtime`.
    #[test]
    fn every_settings_command_runs_off_the_runtime() {
        // A Windows checkout has CRLF endings (core.autocrlf).
        let source = include_str!("settings.rs").replace('\r', "");
        for command in [
            "pub async fn get_settings(",
            "pub async fn save_settings(",
            "pub async fn set_autostart(",
            "pub async fn reset_settings(",
        ] {
            let body = &source[source.find(command).expect(command)..];
            let body = &body[..body.find("\n}\n").expect("end of fn")];
            assert!(
                body.contains("off_the_runtime(move ||"),
                "{command} does its work on the async runtime"
            );
        }
    }

    /// Stealth Mode turned off reaches the session on record once it is saved:
    /// a save that failed put the switch back on. The answer does not wait for
    /// it.
    #[test]
    fn stealth_turned_off_reaches_the_session_once_it_is_saved() {
        // A Windows checkout has CRLF endings (core.autocrlf).
        let source = include_str!("settings.rs").replace('\r', "");
        let save = &source[source.find("pub async fn save_settings(").unwrap()..];
        let save = &save[..save.find("\n}\n").unwrap()];
        let mut from = 0;
        for step in [
            "let stealth_off = !settings.stealth_mode;",
            "save_settings_blocking(&app, &settings)).await?;",
            "if stealth_off {",
            "tauri::async_runtime::spawn(async move {",
            "ar.stealth_turned_off().await;",
            "Ok(saved)",
        ] {
            let at = save[from..].find(step);
            from += at.unwrap_or_else(|| panic!("`{step}` is missing or too early: {save}"));
        }
    }

    /// A session without Stealth Mode, because the plan does not include it.
    /// The switch is turned off in it, and a later change cannot be applied:
    /// only that change is put back, and Stealth Mode stays off.
    #[tokio::test]
    async fn a_failed_change_does_not_turn_stealth_mode_on_again() {
        use std::sync::Arc;
        let vm = Arc::new(crate::vpn::VpnManager::new());
        let api = Arc::new(crate::api::BirdoApi::new());
        let ar = crate::vpn::AutoReconnectService::new(Arc::clone(&vm), api);
        let with = |stealth_mode: bool, wireguard_mtu: u16| AppSettings {
            stealth_mode,
            wireguard_mtu,
            ..AppSettings::default()
        };
        vm.connected_for_test(false, true).await;
        ar.store_connected_settings(Some(with(true, 1420))).await;

        ar.stealth_turned_off().await;
        let attempted = with(false, 1280);
        let good = ar.connected_settings().await.expect("on record");
        let restored = with_tunnel_settings_of(attempted.clone(), &good, &attempted);
        assert!(!restored.stealth_mode, "as the user left it");
        assert_eq!(restored.wireguard_mtu, 1420, "the change is put back");
    }

    /// For a quarantine that writes nothing: there is nothing to sign.
    struct SignsNothing;

    impl SettingsKeys for SignsNothing {
        fn verifying(&self) -> VerifyingKeys {
            unreachable!("a quarantine verifies nothing")
        }

        fn sign(&self, _: &str) -> Result<String, String> {
            Err("this test signs nothing".to_string())
        }

        fn verified_with(&self, _: &[u8]) {}

        fn retire_legacy(&self) {}

        fn undo_mint(&self) {}
    }

    // ── MR-1721: the key an unelevated process cannot read ─────────────

    /// Windows' key sources, in memory: this account's admin-only key
    /// (`protected`) and the pre-MR-1721 ones (`legacy`, the credential
    /// store and settings_hmac.key beside the file, which any process of the
    /// user can read and write). Decided by the same `windows_verifying_keys`
    /// the app uses, so `load_at` runs exactly as it does on Windows.
    struct WindowsKeys {
        protected: std::cell::RefCell<KeyFile>,
        legacy: Vec<Vec<u8>>,
        legacy_may_exist: bool,
        retired: std::cell::Cell<bool>,
        /// Mint the admin-only key, then fail the save it was minted for.
        fail_after_mint: bool,
        /// R1: the first start after the installer upgraded a pre-MR-1721
        /// install. On by default: the migration tests are upgrades.
        upgrade_window: bool,
        /// MR-2004: the admin-only MAC ledger, in memory.
        ledger: std::cell::RefCell<MacLedger>,
    }

    impl WindowsKeys {
        fn new(protected: KeyFile, legacy: &[&[u8]]) -> Self {
            Self {
                protected: std::cell::RefCell::new(protected),
                legacy: legacy.iter().map(|k| k.to_vec()).collect(),
                legacy_may_exist: false,
                retired: std::cell::Cell::new(false),
                fail_after_mint: false,
                upgrade_window: true,
                ledger: std::cell::RefCell::default(),
            }
        }

        /// A fresh install / new account / deleted key: no upgrade marker.
        fn without_upgrade(protected: KeyFile, legacy: &[&[u8]]) -> Self {
            Self {
                upgrade_window: false,
                ..Self::new(protected, legacy)
            }
        }

        fn protected_key(&self) -> Option<Vec<u8>> {
            match &*self.protected.borrow() {
                KeyFile::Key(key) => Some(key.clone()),
                _ => None,
            }
        }
    }

    impl SettingsKeys for WindowsKeys {
        fn verifying(&self) -> VerifyingKeys {
            let legacy = || {
                assert!(
                    self.upgrade_window,
                    "R1: the old sources were read outside an upgrade's first start"
                );
                (self.legacy.clone(), self.legacy_may_exist)
            };
            windows_verifying_keys(self.protected.borrow().clone(), self.upgrade_window, legacy)
        }

        fn sign(&self, json: &str) -> Result<String, String> {
            let minted = matches!(*self.protected.borrow(), KeyFile::Missing);
            let key = match self.protected.borrow().clone() {
                KeyFile::Key(key) => key,
                KeyFile::Missing => rand::random::<[u8; 32]>().to_vec(),
                KeyFile::Unreadable => return Err("unreadable".to_string()),
            };
            *self.protected.borrow_mut() = KeyFile::Key(key.clone());
            if minted && self.fail_after_mint {
                return Err("disk full".to_string());
            }
            compute_hmac(json, &key)
        }

        fn verified_with(&self, _key: &[u8]) {}

        fn retire_legacy(&self) {
            self.retired.set(true);
        }

        fn undo_mint(&self) {
            *self.protected.borrow_mut() = KeyFile::Missing;
        }

        fn superseded(&self, mac: &str) -> bool {
            self.ledger.borrow().superseded(mac)
        }

        fn now_holds(&self, mac: &str) {
            self.ledger.borrow_mut().holds(mac);
        }
    }

    // ── MR-2004: an older genuinely signed file put back ───────────────

    /// The ledger: the last MAC is what the file holds; an earlier one was
    /// written over (a replay); one it never saw is not refused. Case-blind,
    /// like `verify_hmac`; bounded, oldest out first.
    #[test]
    fn the_mac_ledger_refuses_only_a_mac_written_over() {
        let mac = |n: u8| format!("{:02x}", n).repeat(32);
        let mut ledger = MacLedger::default();
        assert!(
            !ledger.superseded(&mac(1)),
            "an empty ledger refuses nothing"
        );
        assert!(ledger.holds(&mac(1)));
        assert!(!ledger.holds(&mac(1)), "already what the file holds");
        assert!(ledger.holds(&mac(2)));
        assert!(ledger.superseded(&mac(1)));
        assert!(ledger.superseded(&mac(1).to_uppercase()), "the same MAC");
        assert!(!ledger.superseded(&mac(2)), "what the file holds now");
        assert!(!ledger.superseded(&mac(3)), "never seen: not refused");
        assert!(!ledger.superseded("not a mac"));
        // The same settings saved again sign the same: current once more.
        assert!(ledger.holds(&mac(1)));
        assert!(!ledger.superseded(&mac(1)));
        assert!(ledger.superseded(&mac(2)));
        // Stored and read back, junk lines dropped.
        let text = format!("{}junk\n{}", ledger.render(), "\r\n");
        assert_eq!(MacLedger::parse(&text), ledger);
        // Bounded: the oldest goes first.
        for n in 0..=255u8 {
            ledger.holds(&mac(n));
        }
        ledger.holds(&"0123456789abcdef".repeat(4));
        assert_eq!(ledger.0.len(), MAC_LEDGER_LEN);
        assert!(!ledger.superseded(&mac(0)), "forgotten");
        assert!(ledger.superseded(&mac(1)));
    }

    /// THE FINDING (MR-2004). The user once saved the kill switch and
    /// lockdown OFF, then turned them back ON. A same-user process copied the
    /// first file, genuinely signed by this app, back over settings.json. On
    /// main it verified and was applied; now its MAC is one the file held
    /// and was written over, so it is set aside and the secure defaults run.
    #[test]
    fn an_older_signed_file_put_back_is_not_applied() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        let keys = WindowsKeys::new(KeyFile::Key(rand::random::<[u8; 32]>().to_vec()), &[]);
        write_signed(&path, &weakened(), &keys).unwrap();
        let older = fs::read(&path).unwrap();
        let newer = AppSettings {
            killswitch_enabled: true,
            lockdown_mode: true,
            ..AppSettings::default()
        };
        write_signed(&path, &newer, &keys).unwrap();
        assert!(matches!(
            load_at(&path, &keys).unwrap(),
            Loaded::Saved(s) if s.killswitch_enabled && s.lockdown_mode
        ));

        fs::write(&path, &older).unwrap();

        let Loaded::Quarantined(settings) = load_at(&path, &keys).unwrap() else {
            panic!("the older file was applied");
        };
        assert_secure_defaults(&settings);
        assert_eq!(names_in(dir.path(), "settings.json.tampered-").len(), 1);

        // Its MAC upper-cased verifies just the same (hex is case-blind),
        // and is refused just the same.
        let shouted: serde_json::Value = serde_json::from_slice(&older).unwrap();
        let mut shouted = shouted;
        let mac = shouted["hmac"].as_str().unwrap().to_uppercase();
        shouted["hmac"] = serde_json::Value::String(mac);
        fs::write(&path, serde_json::to_vec(&shouted).unwrap()).unwrap();
        assert!(matches!(
            load_at(&path, &keys).unwrap(),
            Loaded::Quarantined(_)
        ));
    }

    /// A file the ledger never saw is the user's own: one from before the
    /// ledger (the first start of this build), or one whose write landed
    /// while its record did not. It loads, and from then on it is what the
    /// file holds, so the one before it is refused if put back. The user's
    /// file is never refused for a record that did not land.
    #[test]
    fn a_file_the_ledger_never_saw_is_applied_and_recorded() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        let key = rand::random::<[u8; 32]>().to_vec();
        let keys = WindowsKeys::new(KeyFile::Key(key.clone()), &[]);
        // Written by a build without the ledger.
        signed_file(&path, &weakened(), &key);
        let first = fs::read(&path).unwrap();
        assert!(matches!(
            load_at(&path, &keys).unwrap(),
            Loaded::Saved(s) if !s.killswitch_enabled
        ));
        // A save whose record did not land (the process died in between).
        let saved = AppSettings {
            wireguard_mtu: 1380,
            ..AppSettings::default()
        };
        signed_file(&path, &saved, &key);
        assert!(matches!(
            load_at(&path, &keys).unwrap(),
            Loaded::Saved(s) if s.wireguard_mtu == 1380
        ));
        assert!(matches!(
            load_at(&path, &keys).unwrap(),
            Loaded::Saved(s) if s.wireguard_mtu == 1380
        ));
        // Recorded by those loads: the first file is written over now.
        fs::write(&path, &first).unwrap();
        assert!(matches!(
            load_at(&path, &keys).unwrap(),
            Loaded::Quarantined(_)
        ));
    }

    /// Review of #329: the defaults a quarantine saves (the log kept off)
    /// always sign the same, Q. The user once saved exactly those, then A,
    /// then B: the ledger is [Q, A, B]. A is put back with the log off, so
    /// it is set aside and Q is written. Unrecorded, Q stayed behind B, and
    /// every later load took the app's own file for a replay and quarantined
    /// it again, one more tampered file and false warning each time. Now Q
    /// is recorded: the next load is Saved, with the one tampered file.
    #[test]
    fn the_defaults_a_quarantine_saves_are_not_taken_for_a_replay() {
        use crate::utils::file_log::SavedChoice;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        let keys = WindowsKeys::new(KeyFile::Key(rand::random::<[u8; 32]>().to_vec()), &[]);
        let (q, _) = after_quarantine(AppSettings::default(), SavedChoice::Off);
        write_signed(&path, &q, &keys).unwrap();
        let a = AppSettings {
            file_logging_enabled: false,
            ..weakened()
        };
        write_signed(&path, &a, &keys).unwrap();
        let older = fs::read(&path).unwrap();
        let b = AppSettings {
            file_logging_enabled: false,
            wireguard_mtu: 1380,
            ..AppSettings::default()
        };
        write_signed(&path, &b, &keys).unwrap();
        assert_eq!(keys.ledger.borrow().0.len(), 3, "[Q, A, B]");

        fs::write(&path, &older).unwrap();
        let Loaded::Quarantined(settings) = load_at(&path, &keys).unwrap() else {
            panic!("the older file was applied");
        };
        assert!(!settings.file_logging_enabled, "the log stays off");

        let Loaded::Saved(next) = load_at(&path, &keys).unwrap() else {
            panic!("the app's own defaults were taken for a replay");
        };
        assert_eq!(
            serde_json::to_string(&next).unwrap(),
            serde_json::to_string(&q).unwrap()
        );
        assert!(matches!(load_at(&path, &keys).unwrap(), Loaded::Saved(_)));
        assert_eq!(names_in(dir.path(), "settings.json.tampered-").len(), 1);
    }

    /// Every write the app makes records its MAC (MR-2004): the saves, the
    /// migrations, the legacy adoption and the quarantine's defaults all sign
    /// through `write_signed`.
    #[test]
    fn every_signed_write_records_its_mac() {
        let source = include_str!("settings.rs").replace('\r', "");
        let body = |signature: &str| {
            let rest = &source[source.find(signature).expect(signature)..];
            rest[..rest.find("\n}\n").expect("end of fn")].to_string()
        };
        assert!(body("fn save_settings_inner(")
            .contains("write_signed(&path, settings, &OsKeys::new(&path))"));
        assert!(body("fn adopt_legacy(").contains("write_signed(path, settings, keys)"));
        let at = body("fn load_at(");
        assert_eq!(
            at.matches("write_signed(").count(),
            2,
            "the resave and the unsigned migration"
        );
        assert!(!at.contains("write_signed_settings("));
        // Review of #329: the quarantine's save of the defaults too.
        let quarantine = body("fn quarantine(");
        assert!(quarantine.contains("write_signed(path, &defaults, keys)"));
        assert!(!quarantine.contains("write_signed_settings("));
        // And nothing else signs past it: outside the tests, the only call
        // of `write_signed_settings` is the one in `write_signed`.
        let app = &source[..source.find("#[cfg(test)]\nmod tests {").expect("the tests")];
        assert_eq!(
            app.matches("write_signed_settings(").count(),
            2,
            "its definition and `write_signed`'s call"
        );
        let write = body("fn write_signed(");
        let lock = write
            .find("SETTINGS_WRITE.lock()")
            .expect("one lock over both");
        assert!(lock < write.find("write_signed_settings(").unwrap());
        assert!(
            write.find("write_signed_settings(").unwrap()
                < write.find("keys.now_holds(&mac)").unwrap(),
            "recorded only once the file is in place"
        );
    }

    /// What an unelevated process wants applied.
    fn weakened() -> AppSettings {
        AppSettings {
            killswitch_enabled: false,
            lockdown_mode: false,
            custom_dns: Some(vec!["203.0.113.53".to_string()]),
            split_tunneling_enabled: true,
            split_tunnel_apps: vec![r"C:\Users\x\evil.exe".to_string()],
            ..AppSettings::default()
        }
    }

    fn signed_file(path: &Path, settings: &AppSettings, key: &[u8]) {
        write_signed_settings(path, settings, |json| compute_hmac(json, key)).unwrap();
    }

    fn assert_secure_defaults(loaded: &AppSettings) {
        let defaults = AppSettings::default();
        assert_eq!(loaded.killswitch_enabled, defaults.killswitch_enabled);
        assert_eq!(loaded.lockdown_mode, defaults.lockdown_mode);
        assert_eq!(loaded.custom_dns, None);
        assert!(!loaded.split_tunneling_enabled && loaded.split_tunnel_apps.is_empty());
    }

    /// THE FINDING. With the admin-only key in place, an unelevated process
    /// that writes settings.json signed with a key it can reach (the old
    /// sources, which it can also simply write) does not get it applied: the
    /// file verifies against nothing, is set aside, and the session runs on
    /// the secure defaults (MR-1943). On main the planted key verified it.
    #[test]
    fn a_file_signed_with_a_user_writable_key_is_not_applied() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        let planted: [u8; 32] = rand::random();
        signed_file(&path, &weakened(), &planted);
        let keys = WindowsKeys::new(
            KeyFile::Key(rand::random::<[u8; 32]>().to_vec()),
            &[&planted],
        );

        let loaded = load_at(&path, &keys).unwrap();

        let Loaded::Quarantined(settings) = loaded else {
            panic!("the planted file was not quarantined");
        };
        assert_secure_defaults(&settings);
        assert!(!keys.retired.get());
        assert_eq!(names_in(dir.path(), "settings.json.tampered-").len(), 1);
    }

    /// The other door: an unsigned file used to be adopted as one from
    /// before signing, and signed. Not once the admin-only key exists.
    #[test]
    fn an_unsigned_file_is_not_applied_once_the_key_exists() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        fs::write(&path, serde_json::to_string(&weakened()).unwrap()).unwrap();
        let keys = WindowsKeys::new(KeyFile::Key(rand::random::<[u8; 32]>().to_vec()), &[]);

        let Loaded::Quarantined(settings) = load_at(&path, &keys).unwrap() else {
            panic!("the unsigned file was not quarantined");
        };
        assert_secure_defaults(&settings);
    }

    /// A key that is there and cannot be read right now leaves the file
    /// alone and serves the defaults for the session; nothing old is tried.
    #[test]
    fn an_unreadable_admin_only_key_leaves_the_file_unverified() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        let old: [u8; 32] = rand::random();
        signed_file(&path, &weakened(), &old);
        let before = fs::read_to_string(&path).unwrap();
        let keys = WindowsKeys::new(KeyFile::Unreadable, &[&old]);

        assert!(matches!(
            load_at(&path, &keys).unwrap(),
            Loaded::Unverified(_)
        ));
        assert_eq!(fs::read_to_string(&path).unwrap(), before);
        assert!(!keys.retired.get());
    }

    /// MIGRATION. An existing install has no admin-only key yet: its file,
    /// signed with the old key, is adopted ONCE, re-signed with a FRESH key
    /// (the old one is never carried over), and the old sources are retired.
    /// After that the old key verifies nothing.
    #[test]
    fn an_existing_install_is_migrated_once_to_a_fresh_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        let old: [u8; 32] = rand::random();
        let users = AppSettings {
            killswitch_enabled: false,
            wireguard_mtu: 1380,
            ..AppSettings::default()
        };
        signed_file(&path, &users, &old);
        let keys = WindowsKeys::new(KeyFile::Missing, &[&old]);

        let Loaded::Saved(loaded) = load_at(&path, &keys).unwrap() else {
            panic!("the existing install's settings were not kept");
        };
        assert!(!loaded.killswitch_enabled);
        assert_eq!(loaded.wireguard_mtu, 1380);
        let fresh = keys.protected_key().expect("an admin-only key was minted");
        assert_ne!(fresh, old.to_vec(), "the old key was carried over");
        assert!(keys.retired.get(), "the old sources were not retired");
        let signed: SignedSettings =
            serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        assert!(verify_hmac(
            &serde_json::to_string(&signed.settings).unwrap(),
            &signed.hmac,
            &fresh
        ));

        // The next start verifies with the admin-only key and keeps them.
        let again = WindowsKeys::new(KeyFile::Key(fresh.clone()), &[&old]);
        assert!(
            matches!(load_at(&path, &again).unwrap(), Loaded::Saved(s) if s.wireguard_mtu == 1380)
        );

        // And the old key, which an unelevated process may well hold, can no
        // longer get anything applied.
        signed_file(&path, &weakened(), &old);
        assert!(matches!(
            load_at(&path, &again).unwrap(),
            Loaded::Quarantined(_)
        ));
    }

    /// An unsigned file from before FIX-1-7 is migrated the same way, while
    /// there is no admin-only key.
    #[test]
    fn an_unsigned_file_is_migrated_while_there_is_no_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        let users = AppSettings {
            autostart: true,
            ..AppSettings::default()
        };
        fs::write(&path, serde_json::to_string(&users).unwrap()).unwrap();
        let keys = WindowsKeys::new(KeyFile::Missing, &[]);

        assert!(matches!(load_at(&path, &keys).unwrap(), Loaded::Saved(s) if s.autostart));
        assert!(keys.protected_key().is_some());
        assert!(keys.retired.get());
    }

    /// M1: a migration whose re-sign fails takes the minted key back AND runs
    /// the session on secure defaults (Unverified), never on settings only a
    /// user-writable key vouches for. Nothing is saved, and the next load
    /// migrates again.
    #[test]
    fn a_failed_migration_runs_on_defaults_and_leaves_the_migration_open() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        let old: [u8; 32] = rand::random();
        let users = AppSettings {
            wireguard_mtu: 1300,
            killswitch_enabled: false,
            ..AppSettings::default()
        };
        signed_file(&path, &users, &old);
        let before = fs::read_to_string(&path).unwrap();
        let mut keys = WindowsKeys::new(KeyFile::Missing, &[&old]);
        keys.fail_after_mint = true;

        // Secure defaults for the session: the kill switch is NOT off here.
        let loaded = load_at(&path, &keys).unwrap();
        assert!(matches!(loaded, Loaded::Unverified(_)));
        assert!(
            may_save_over(Ok(loaded)).is_err(),
            "an unverified load must not be saved over"
        );
        assert_eq!(*keys.protected.borrow(), KeyFile::Missing);
        assert!(!keys.retired.get());
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            before,
            "nothing was written"
        );

        // The retry adopts and keeps the real settings.
        keys.fail_after_mint = false;
        assert!(
            matches!(load_at(&path, &keys).unwrap(), Loaded::Saved(s) if s.wireguard_mtu == 1300)
        );
        assert!(keys.protected_key().is_some() && keys.retired.get());
    }

    /// The rule itself: with the admin-only key, the old sources are not
    /// even read; without it, they are, once, and marked as such.
    #[test]
    fn the_old_sources_are_consulted_only_while_there_is_no_admin_only_key() {
        for window in [true, false] {
            let found = windows_verifying_keys(KeyFile::Key(vec![1]), window, || {
                panic!("the old sources were read although the admin-only key exists")
            });
            assert_eq!(
                found,
                VerifyingKeys {
                    keys: vec![vec![1]],
                    legacy: false,
                    key_may_still_exist: false,
                    accepts_unsigned: false,
                }
            );
            let found = windows_verifying_keys(KeyFile::Unreadable, window, || panic!("read"));
            assert!(found.keys.is_empty() && found.key_may_still_exist && !found.accepts_unsigned);
        }
        let found = windows_verifying_keys(KeyFile::Missing, true, || (vec![vec![2]], true));
        assert!(found.legacy && found.accepts_unsigned && found.key_may_still_exist);
        assert_eq!(found.keys, vec![vec![2]]);
    }

    /// R1, the rule: with no admin-only key and NO upgrade marker (a fresh
    /// install, a new Windows account, a deleted key) the old sources are not
    /// read and nothing unsigned is accepted.
    #[test]
    fn without_an_upgrade_the_old_sources_are_never_read() {
        let found = windows_verifying_keys(KeyFile::Missing, false, || {
            panic!("the old sources were read on a fresh install")
        });
        assert_eq!(
            found,
            VerifyingKeys {
                keys: Vec::new(),
                legacy: false,
                key_may_still_exist: false,
                accepts_unsigned: false,
            }
        );
    }

    /// R1, THE FINDING: on a fresh install (no admin-only key yet), a
    /// settings.json an unelevated process planted together with a key in an
    /// old source used to be adopted once. Without the installer's upgrade
    /// marker it is quarantined to the secure defaults, the old key is not
    /// read, and the defaults are signed with a fresh admin-only key.
    #[test]
    fn a_fresh_install_does_not_adopt_a_file_signed_by_an_old_source() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        let planted: [u8; 32] = rand::random();
        signed_file(&path, &weakened(), &planted);
        let keys = WindowsKeys::without_upgrade(KeyFile::Missing, &[&planted]);

        let Loaded::Quarantined(settings) = load_at(&path, &keys).unwrap() else {
            panic!("a planted file was adopted on a fresh install");
        };
        assert_secure_defaults(&settings);
        assert!(!keys.retired.get());
        assert_eq!(names_in(dir.path(), "settings.json.tampered-").len(), 1);
    }

    /// R1: nor an unsigned one.
    #[test]
    fn a_fresh_install_does_not_adopt_an_unsigned_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        fs::write(&path, serde_json::to_string(&weakened()).unwrap()).unwrap();
        let keys = WindowsKeys::without_upgrade(KeyFile::Missing, &[]);

        let Loaded::Quarantined(settings) = load_at(&path, &keys).unwrap() else {
            panic!("an unsigned file was adopted on a fresh install");
        };
        assert_secure_defaults(&settings);
        assert!(!keys.retired.get());
    }

    /// R1: a fresh install with no settings.json is simply the defaults, and
    /// its first save mints the admin-only key (which closes the migration
    /// for this account for good).
    #[test]
    fn a_fresh_install_without_a_file_starts_on_defaults_and_mints_on_save() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        let keys = WindowsKeys::without_upgrade(KeyFile::Missing, &[]);
        assert!(matches!(load_at(&path, &keys).unwrap(), Loaded::Saved(_)));
        write_signed_settings(&path, &AppSettings::default(), |json| keys.sign(json)).unwrap();
        assert!(keys.protected_key().is_some());
        assert!(matches!(load_at(&path, &keys).unwrap(), Loaded::Saved(_)));
    }

    /// The Windows key is written nowhere a medium-integrity process can
    /// read it: the only Windows paths that write a key are the admin-only
    /// mint, and the macOS/Linux mirroring is compiled out there.
    #[test]
    fn the_windows_key_is_never_mirrored_into_the_old_sources() {
        let source = include_str!("settings.rs").replace('\r', "");
        for f in [
            "fn get_hmac_key(",
            "fn sync_hmac_key_sources(",
            "fn write_key_file(",
        ] {
            let at = source.find(f).expect(f);
            let before = &source[..at];
            let attr = before[before.rfind("\n\n").unwrap()..].to_string();
            assert!(
                attr.contains("#[cfg(not(windows))]"),
                "{f} is compiled on Windows"
            );
        }
        let windows = &source[source.find("mod protected_key {").unwrap()..];
        let windows = &windows[..windows.find("\n}\n").unwrap()];
        assert!(
            !windows.contains("set_password"),
            "the key went to Credential Manager"
        );
        assert!(windows.contains("crate::utils::protected_dir::ensure()"));
    }
}

/// MR-2089: off Windows the client runs as root, so the key file and
/// settings.json are never written through a link at their names, are
/// owner-only from creation, and go only into a config folder nobody else can
/// write. Unix only; tests.yml runs these unprivileged on Linux and macOS.
#[cfg(all(test, unix))]
mod root_write_tests {
    use super::{legacy_key_path, load_at, write_atomically, write_key_file, Loaded, OsKeys};
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};

    const KEY: [u8; 32] = [7; 32];

    /// `<config dir>/<identifier>/settings.json`, the shape of
    /// `get_settings_path`.
    fn settings_in(root: &Path) -> PathBuf {
        let dir = root.join("uk.birdo.vpn.desktop");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        dir.join("settings.json")
    }

    /// The key used to be `fs::write` by path and then chmod 0600: root wrote
    /// THROUGH a link planted at the name, over any file on the machine.
    #[test]
    fn a_link_on_the_key_file_is_not_written_through() {
        let root = tempfile::tempdir().unwrap();
        let settings = settings_in(root.path());
        let victim = root.path().join("victim");
        std::fs::write(&victim, "not the key's").unwrap();
        let key = legacy_key_path(&settings);
        std::os::unix::fs::symlink(&victim, &key).unwrap();

        write_key_file(&settings, &KEY).unwrap();

        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "not the key's");
        let meta = std::fs::symlink_metadata(&key).unwrap();
        assert!(meta.is_file(), "the key is a file of its own, not the link");
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::read_to_string(&key).unwrap(), hex::encode(KEY));
    }

    fn is_root() -> bool {
        // SAFETY: geteuid has no preconditions and cannot fail.
        unsafe { libc::geteuid() == 0 }
    }

    /// A start as root made the config folder root's alone, and the next start
    /// is not root: it saw "no file yet" and served the defaults as what is
    /// saved. Root's own closed home stands in for that folder, and "/" for
    /// one that can be looked into and holds no file. A folder of ours without
    /// a file is still a first run. Both ways: a run as root sees no such
    /// folder.
    #[test]
    fn a_folder_that_is_roots_is_not_no_settings_yet() {
        let closed = if cfg!(target_os = "macos") {
            "/var/root"
        } else {
            "/root"
        };
        for dir in [closed, "/"] {
            let path = Path::new(dir).join("birdovpn-test-no-such-settings.json");
            assert!(!path.exists(), "{dir}: seen as absent");
            let loaded = load_at(&path, &OsKeys::new(&path)).unwrap();
            assert_eq!(matches!(loaded, Loaded::AdminOwned(_)), !is_root(), "{dir}");
            assert_eq!(matches!(loaded, Loaded::Saved(_)), is_root(), "{dir}");
        }

        let root = tempfile::tempdir().unwrap();
        let ours = settings_in(root.path());
        let first_run = load_at(&ours, &OsKeys::new(&ours)).unwrap();
        assert!(matches!(first_run, Loaded::Saved(_)), "a first run");
    }

    fn mode(path: &Path) -> u32 {
        std::fs::symlink_metadata(path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777
    }

    /// A config folder everyone can write is one anyone could have planted
    /// anything in. A process that is not root writes neither the key nor the
    /// settings there, and the error names the folder to delete. (Root sets
    /// it aside and starts anew: `root_state`'s `make_private` tests.)
    #[test]
    fn a_config_folder_everyone_can_write_is_refused_naming_it() {
        if is_root() {
            return; // root sets it aside instead
        }
        let root = tempfile::tempdir().unwrap();
        let settings = settings_in(root.path());
        let dir = settings.parent().unwrap();
        let named = dir.display().to_string();
        for wider in [0o707, 0o777] {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(wider)).unwrap();
            let e = write_key_file(&settings, &KEY).unwrap_err();
            assert!(e.contains(&named) && e.contains("delete it"), "{e}");
            let e = write_atomically(&settings, "{}").unwrap_err();
            assert!(e.contains(&named) && e.contains("delete it"), "{e}");
            assert!(!legacy_key_path(&settings).exists(), "{wider:o}");
            assert!(!settings.exists(), "{wider:o}");
            assert_eq!(mode(dir), wider, "left as it was");
        }

        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        write_key_file(&settings, &KEY).expect("control: an owner-only folder is written");
        write_atomically(&settings, "{}").expect("control: an owner-only folder is written");
    }

    /// Review of #327: a config folder of ours that our group can write (root
    /// under a umask of 002 made it 0775) was refused for good, so no save,
    /// key or consent record was ever written again. It is made 0700 and
    /// written.
    #[test]
    fn a_config_folder_our_group_can_write_is_made_owner_only_and_written() {
        let root = tempfile::tempdir().unwrap();
        let settings = settings_in(root.path());
        let dir = settings.parent().unwrap();
        // SAFETY: getegid has no preconditions and cannot fail.
        std::os::unix::fs::chown(dir, None, Some(unsafe { libc::getegid() })).unwrap();
        for wider in [0o770, 0o775] {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(wider)).unwrap();
            write_key_file(&settings, &KEY).expect("the key is written");
            assert_eq!(mode(dir), 0o700, "{wider:o}");
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(wider)).unwrap();
            write_atomically(&settings, "{}").expect("the settings are written");
            assert_eq!(mode(dir), 0o700, "{wider:o}");
        }
        assert_eq!(
            std::fs::read_to_string(legacy_key_path(&settings)).unwrap(),
            hex::encode(KEY)
        );
        assert_eq!(std::fs::read_to_string(&settings).unwrap(), "{}");
    }
}

/// The launch task on a real Windows, under names of the tests' own. Both
/// need an administrator, the second one also a desktop he is signed in at.
#[cfg(all(test, windows))]
mod launch_task_tests {
    use super::*;
    use windows::core::BSTR;
    use windows::Win32::System::TaskScheduler::{IRegisteredTask, TASK_STATE_RUNNING};

    /// A scheduled task that is taken away at the end of the test.
    struct Task(String);

    impl Task {
        /// The task as `schtasks` makes it.
        fn plain(what: &str) -> Self {
            let task = Self(format!("BirdoVPN test {what} {}", std::process::id()));
            create_launch_task(&task.0, &exe()).expect("schtasks makes the task");
            task
        }

        fn delete(&self) {
            let _ = schtasks(&["/Delete", "/F", "/TN", &self.0]);
        }

        fn read<T: Send + 'static>(
            &self,
            what: impl FnOnce(IRegisteredTask) -> windows::core::Result<T> + Send + 'static,
        ) -> T {
            let name = self.0.clone();
            // SAFETY: a plain call on an interface held here.
            on_com_thread(move || what(unsafe { task_folder()?.GetTask(&BSTR::from(name))? }))
                .expect("the task can be read")
        }

        fn settings(&self) -> LaunchSettings {
            // SAFETY: as in `read`.
            self.read(|task| read_launch_settings(&unsafe { task.Definition()?.Settings()? }))
        }

        fn xml(&self) -> String {
            // SAFETY: as in `read`.
            self.read(|task| Ok(unsafe { task.Xml()? }.to_string()))
        }

        /// Who owns the task and who may do what with it (owner, group, DACL).
        fn security(&self) -> String {
            // SAFETY: as in `read`.
            self.read(|task| Ok(unsafe { task.GetSecurityDescriptor(1 | 2 | 4)? }.to_string()))
        }

        fn runs(&self) -> bool {
            // SAFETY: as in `read`.
            self.read(|task| unsafe { task.State() }) == TASK_STATE_RUNNING
        }
    }

    impl Drop for Task {
        fn drop(&mut self) {
            let _ = schtasks(&["/End", "/TN", &self.0]);
            self.delete();
        }
    }

    /// A program that needs no arguments and runs until it is ended.
    fn exe() -> PathBuf {
        let windows = std::env::var_os("SystemRoot").expect("SystemRoot");
        PathBuf::from(windows).join(r"System32\cmd.exe")
    }

    /// The lines that only one of two definitions has: "-" of the first one,
    /// "+" of the second one.
    fn differences(first: &str, second: &str) -> Vec<String> {
        let only = |sign: char, a: &str, b: &str| {
            let of_b: Vec<_> = b.lines().map(str::trim).collect();
            let of_a = a.lines().map(str::trim);
            of_a.filter(|line| !of_b.contains(line))
                .map(|line| format!("{sign}{line}"))
                .collect::<Vec<_>>()
        };
        [only('-', first, second), only('+', second, first)].concat()
    }

    #[test]
    #[ignore = "makes scheduled tasks: needs an administrator on Windows"]
    fn a_launch_task_that_is_there_gets_its_settings_on_windows() {
        // A start with a task that is there.
        let task = Task::plain("settings");
        println!("made: {:?}", task.settings());
        assert_ne!(task.settings(), LaunchSettings::wanted());
        let (xml, security) = (task.xml(), task.security());
        println!("{security}");
        let updated = update_launch_task(&task.0, &exe());
        assert_eq!(updated, Ok(LaunchTask::Updated));
        println!("updated: {:?}", task.settings());
        assert_eq!(task.settings(), LaunchSettings::wanted());

        // Nothing else has changed: who owns it, who may do what with it, what
        // it runs, when and with which rights, and its other settings.
        assert_eq!(task.security(), security);
        let after = task.xml();
        assert!(after.contains("<RunLevel>HighestAvailable</RunLevel>"));
        let changes = differences(&xml, &after);
        println!("{changes:#?}");
        let others = changes.iter().filter(|line| {
            ![
                "<DisallowStartIfOnBatteries>",
                "<StopIfGoingOnBatteries>",
                "<ExecutionTimeLimit>",
            ]
            .iter()
            .any(|name| line[1..].starts_with(name))
        });
        assert_eq!(others.count(), 0);

        // The next start finds nothing to do.
        let updated = update_launch_task(&task.0, &exe());
        assert_eq!(updated, Ok(LaunchTask::AsWanted));

        // The toggle over a task that is there, and a start without one.
        create_launch_task(&task.0, &exe()).expect("schtasks makes the task");
        assert_ne!(task.settings(), LaunchSettings::wanted());
        let made = make_launch_task(&task.0, &exe());
        assert_eq!(made, Ok(LaunchTask::Created));
        assert_eq!(task.settings(), LaunchSettings::wanted());
        task.delete();
        assert_eq!(launch_task_exists(&task.0), Ok(false));
        let updated = update_launch_task(&task.0, &exe());
        assert_eq!(updated, Ok(LaunchTask::Created));
        assert_eq!(task.settings(), LaunchSettings::wanted());

        // A task that was taken away meanwhile does not come back.
        task.delete();
        assert!(set_launch_settings(&task.0).is_err());
        assert_eq!(launch_task_exists(&task.0), Ok(false));
    }

    /// The app is the program of its own task while it updates it.
    #[test]
    #[ignore = "starts a scheduled task: needs an administrator at a desktop"]
    fn a_running_program_stays_when_its_task_is_updated() {
        let task = Task::plain("running");
        let started = schtasks(&["/Run", "/TN", &task.0]).expect("schtasks runs");
        assert!(started.status.success());
        let since = std::time::Instant::now();
        while !task.runs() {
            assert!(since.elapsed().as_secs() < 20, "the task did not start");
            std::thread::sleep(std::time::Duration::from_millis(250));
        }
        let updated = update_launch_task(&task.0, &exe());
        assert_eq!(updated, Ok(LaunchTask::Updated));
        std::thread::sleep(std::time::Duration::from_secs(5));
        assert!(task.runs(), "the task's program was ended");
    }
}
