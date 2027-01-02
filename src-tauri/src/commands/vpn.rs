//! VPN commands
//!
//! Handles VPN connection, disconnection, and status reporting. The connect
//! and teardown orchestration lives in `commands::session`; the commands here
//! are thin wrappers over it, and every one returns `IpcError` (contract §2).

use serde::Serialize;
use tauri::{AppHandle, Manager, State};

use crate::api::types::ConnectResponse;
use crate::api::types::VpnConfig;
use crate::api::BirdoApi;
use crate::commands::ipc_error::{IpcError, IpcErrorCode};
use crate::commands::session::{
    connect_session, connect_session_for, end_session, ensure_signed_in, ConnectPurpose,
    ConnectTarget, EndReason,
};
use crate::commands::settings::{
    load_session_settings_off_runtime, load_settings_off_runtime, load_settings_to_reapply,
    AppSettings,
};
use crate::storage::CredentialStore;
use crate::vpn::auto_reconnect::ReconnectInfo;
use crate::vpn::manager::{
    BlockEnd, ConnectPhase, ConnectionState, GaveUp, MultiHopStatus, VpnManager,
};
use crate::vpn::relay_retry::{self, SelectionOrigin};
use crate::vpn::xray::XrayManager;
use crate::vpn::AutoReconnectService;
use crate::vpn::WgPrivateKey;

// FIX-1-1: Client-side WireGuard key generation
use base64::Engine as _;
use zeroize::Zeroizing;

#[derive(Debug, Serialize)]
pub struct ConnectionStats {
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub packets_in: u64,
    pub packets_out: u64,
    pub uptime_seconds: u64,
    pub current_latency_ms: Option<u32>,
}

/// Get the device name for this machine.
///
/// The derivation moved to `crate::utils` so the auth payloads (which live in
/// `api::types` and cannot reach a `pub(super)` item in `commands`) label a
/// machine exactly the way the VPN commands do. Kept as a thin alias because
/// the connect paths and `commands::auth` already call it by this name.
pub(super) fn get_device_name() -> String {
    crate::utils::get_device_name()
}

// ─── ADAPTIVE TRANSPORT ──────────────────────────────────────────────────────
//
// Desktop twin of Android's TransportProbe + VpnManager.onTransportBlocked
// (birdo-client-mobile). Android reports Connected before any handshake, so it
// needs a post-connect probe; the desktop `WireGuardSession` performs an
// EXPLICIT establish-time handshake (3 attempts x 5s recv timeout,
// wireguard_new.rs) and the whole connect FAILS when the network silently eats
// it — which on a DPI-filtered network (Iran, Russia, Bangladesh) is exactly
// what happens. That failure IS the probe verdict, so the fallback lives in
// `session::connect_session`: classify the error, re-ask the backend with
// `fallbackReason` (granted on ANY plan, including anonymous — see backend
// ConnectDto), and rebuild the same session over Xray Reality.

/// Wire value for "no WireGuard handshake inside the window" — the common DPI
/// case. MUST match the backend ConnectDto `fallbackReason` @IsIn list.
pub(crate) const FALLBACK_HANDSHAKE_TIMEOUT: &str = "handshake-timeout";
/// Wire value for "the transport was actively refused" (ICMP unreachable, RST,
/// or this computer would not send the handshake).
pub(crate) const FALLBACK_TRANSPORT_BLOCKED: &str = "transport-blocked";

/// Classify a failed connect: `Some(reason)` when the establish-time WireGuard
/// handshake got no answer or was refused and an automatic stealth retry is
/// warranted; `None` for every other failure (auth, config, elevation,
/// server-side rejection…), where a fallback would only mask the real error.
/// Keyed on the TYPED transport outcome `IpcError::from_tunnel_failure`
/// records, not on the wording of the message (W1-024).
pub(crate) fn transport_fallback_reason(error: &IpcError) -> Option<&'static str> {
    use crate::commands::ipc_error::TransportFailure;
    match error.transport? {
        TransportFailure::NoResponse => Some(FALLBACK_HANDSHAKE_TIMEOUT),
        TransportFailure::Refused | TransportFailure::NotSent => Some(FALLBACK_TRANSPORT_BLOCKED),
    }
}

/// A stored `fallbackReason` as the wire value it was, `None` for anything
/// that is not one.
pub(crate) fn known_fallback_reason(reason: &str) -> Option<&'static str> {
    [FALLBACK_HANDSHAKE_TIMEOUT, FALLBACK_TRANSPORT_BLOCKED]
        .into_iter()
        .find(|known| *known == reason)
}

fn connect_failure_message(response: &ConnectResponse) -> String {
    // The `error_code` arm that used to sit between these two was removed
    // with ProtocolErrorCode (see api/types.rs): the server never sent the
    // `errorCode` key, so it was always None and this was always
    // `message` -> "Connection failed" in practice.
    response
        .message
        .clone()
        .unwrap_or_else(|| "Connection failed".to_string())
}

/// AUD-DESK-08: refuse a response whose relay the kill switch could not
/// permit. The relay the permit names is an IPv4 address, which is all the
/// server sends (the node's address); for a host name the permit stayed on
/// the previous relay (`session::apply_relay_permit`). The Stealth relay,
/// which the permit names instead of the local proxy when Stealth is used
/// (`session::prepare_tunnel`), likewise. Checked before the Stealth helper
/// starts (`prepare_tunnel`, review of #446) and again by
/// [`build_vpn_config`]. A port does not matter here; a missing endpoint is
/// `build_vpn_config`'s to report.
pub(crate) fn check_permittable_relays(response: &ConnectResponse) -> Result<(), String> {
    let direct = response.endpoint.as_deref();
    let stealth = response
        .xray_endpoint
        .as_deref()
        .filter(|_| response.stealth_enabled.unwrap_or(false));
    for relay in direct.into_iter().chain(stealth) {
        if parse_endpoint_ip(relay).is_none() {
            return Err("Invalid endpoint in server response: not an IPv4 address".to_string());
        }
    }
    Ok(())
}

/// H-2 FIX: Shared helper to extract VPN config from ConnectResponse.
/// Previously duplicated ~60 lines between connect_vpn and quick_connect.
/// Any security fix (DNS validation, field extraction) now only needs one change.
///
/// F-05 FIX: Accepts optional custom_dns from user settings. When provided,
/// overrides the server-supplied DNS addresses (after validation).
///
/// FIX-1-1 / C-24 (W1-031): the config carries no private key at all (MR-822).
/// The client's key is a [`WgPrivateKey`] the connect attempt generates and
/// moves to the tunnel beside this config (`VpnManager::connect`). The
/// server-generated fallback is gone, and accepting a key from the backend
/// would hand the server the client's secret: the response types no longer
/// deserialize a `privateKey` field, and nothing can deserialize into a
/// `WgPrivateKey`.
/// P3-1: `custom_mtu`: 0 = use server default, 1280-1500 = user override.
/// `custom_port`: the `wireguard_port` setting, applied only as far as
/// [`dialable_wireguard_port`] allows.
pub fn build_vpn_config(
    response: ConnectResponse,
    server_id: &str,
    custom_dns: Option<Vec<String>>,
    custom_mtu: u16,
    custom_port: &str,
) -> Result<(VpnConfig, String), String> {
    if !response.success {
        let msg = connect_failure_message(&response);
        tracing::error!("Server rejected connection: {}", msg);
        return Err(msg);
    }
    check_permittable_relays(&response)?;

    // Extract required fields from response
    let key_id = response.key_id.ok_or("Missing key_id in response")?;
    let public_key = response
        .public_key
        .ok_or("Missing public_key in response")?;
    let assigned_ip = response
        .assigned_ip
        .ok_or("Missing assigned_ip in response")?;
    let server_public_key = response
        .server_public_key
        .ok_or("Missing server_public_key in response")?;
    let endpoint = response.endpoint.ok_or("Missing endpoint in response")?;
    let preshared_key = response.preshared_key; // Optional

    // FIX-R7: Validate DNS addresses to prevent command injection via netsh
    // F-05 FIX: Use custom DNS from user settings if provided, otherwise fall back to server response
    let custom_dns = custom_dns.filter(|d| !d.is_empty());
    let dns_is_custom = custom_dns.is_some();
    let dns_source = custom_dns.unwrap_or_else(|| {
        response.dns.unwrap_or_else(|| {
            // Server supplied no DNS and the user set none — fall back to public
            // resolvers. Log this for transparency: the user's resolver in this
            // case is not one they (or the server) explicitly chose.
            tracing::warn!(
                "No DNS provided by user settings or server response; \
                 falling back to public resolvers (1.1.1.1, 1.0.0.1)"
            );
            vec!["1.1.1.1".to_string(), "1.0.0.1".to_string()]
        })
    });
    let dns: Vec<String> = dns_source
        .into_iter()
        .filter(|d| d.parse::<std::net::IpAddr>().is_ok())
        .collect();
    if dns.is_empty() {
        return Err("No valid DNS addresses in server response".to_string());
    }

    // Separate IPv4 and IPv6 CIDRs for the tunnel.
    // IPv4 routes go to allowed_ips (used by existing Wintun routing).
    // IPv6 routes go to allowed_ips_v6 (for future dual-stack support).
    let all_ips = response
        .allowed_ips
        .unwrap_or_else(|| vec!["0.0.0.0/0".to_string()]);
    let allowed_ips: Vec<String> = all_ips
        .iter()
        .filter(|ip| !ip.contains(':'))
        .cloned()
        .collect();
    let allowed_ips_v6: Vec<String> = all_ips
        .iter()
        .filter(|ip| ip.contains(':'))
        .cloned()
        .collect();
    let allowed_ips = if allowed_ips.is_empty() {
        vec!["0.0.0.0/0".to_string()]
    } else {
        allowed_ips
    };

    // P3-1: Apply custom MTU from user settings (0 = server default)
    let mtu = if (1280..=1500).contains(&custom_mtu) {
        custom_mtu
    } else {
        response.mtu.unwrap_or(1420)
    };

    // The WireGuard port setting, as far as a relay can answer it.
    let endpoint = match dialable_wireguard_port(custom_port) {
        Some(port) => match endpoint.rfind(':') {
            Some(colon) => format!("{}:{}", &endpoint[..colon], port),
            None => format!("{}:{}", endpoint, port),
        },
        None => endpoint,
    };
    let persistent_keepalive = response.persistent_keepalive.unwrap_or(25);

    // Get server name for display
    let server_name = response
        .server_node
        .map(|n| n.name)
        .unwrap_or_else(|| format!("Server {}", server_id));

    let mut config = VpnConfig {
        server_id: server_id.to_string(),
        key_id,
        public_key,
        server_public_key,
        preshared_key,
        endpoint,
        allowed_ips,
        dns,
        custom_dns: dns_is_custom,
        client_ip: assigned_ip,
        // Present only for ipv6Enabled nodes — drives the tunnel to ROUTE IPv6
        // instead of blocking it.
        client_ipv6: response.client_ipv6,
        allowed_ips_v6,
        mtu,
        persistent_keepalive,
    };

    // P1-dk-allowedips-no-default-coverage: refuse a scope that leaves part of
    // the address space outside the tunnel — a hostile/compromised backend
    // must not be able to shrink allowed_ips so traffic egresses in the clear
    // under a green "Protected". This is the single choke point every connect
    // path funnels through (session::prepare_tunnel, which the user connect,
    // Multi-Hop and auto-reconnect all share); the per-platform tunnels
    // re-check it in validate_config as defense in depth. What passes is kept
    // in one spelling, the one the route code of every platform splits.
    crate::vpn::settle_scope(&mut config)?;

    Ok((config, server_name))
}

/// The only port the relays accept WireGuard on: vpn-a3 measured all ten — no
/// DNAT, nothing listening on a public 53 (WIN-FIX-3).
pub(crate) const RELAY_WIREGUARD_PORT: u16 = 51820;

/// The port a `wireguard_port` setting may make a connect dial: 51820, or
/// `None` for the server's own endpoint. "53" and custom numbers, which
/// earlier builds offered and no relay answers, are never dialled — whatever a
/// stale settings file or a session's reconnect record still says. The
/// settings load migrates them to "auto" (`settings::migrate_wireguard_port`),
/// and since MR-920 a saved "51820" too, so in practice every connect takes
/// the server's endpoint. Android applies the same rule.
pub(crate) fn dialable_wireguard_port(setting: &str) -> Option<u16> {
    (setting.trim() == "51820").then_some(RELAY_WIREGUARD_PORT)
}

/// Generate a X25519 keypair for WireGuard. Returns (private_key,
/// client_public_key_b64).
/// MR-822: the private key is never encoded: it stays a [`WgPrivateKey`],
/// which the caller moves to the tunnel and which wipes itself if dropped
/// first. It used to be returned as a base64 `String`.
/// pub(crate) (was pub(super)) so api/contract_tests.rs can run the REAL
/// producer through the schema's `clientPublicKey` pattern instead of a
/// hand-typed 44-char literal that would pass no matter what this emits.
pub(crate) fn generate_wireguard_keypair() -> (WgPrivateKey, String) {
    let private_key = WgPrivateKey::generate();
    let client_public_key =
        base64::engine::general_purpose::STANDARD.encode(private_key.public_key().as_bytes());
    (private_key, client_public_key)
}

/// VPN settings extracted from the user's AppSettings.
/// Returned by `apply_vpn_settings` so callers don't need to re-read the file.
pub struct VpnSettings {
    pub custom_dns: Option<Vec<String>>,
    pub local_network_sharing: bool,
    /// 0 = use server default, 1280-1500 = user override.
    pub custom_mtu: u16,
    /// The `wireguard_port` setting; see [`dialable_wireguard_port`].
    pub custom_port: String,
    /// Enable Xray Reality stealth tunnel
    pub stealth_mode: bool,
    /// Enable post-quantum protection (BirdoPQ, ML-KEM-1024; not Rosenpass)
    pub quantum_protection: bool,
    /// BirdoShield: request the fleet's filtering DNS resolver for this
    /// device (per-device `dnsFiltering` connect flag, OPEN-WORK D18).
    pub dns_filtering: bool,
    /// The whole settings file these were read from: what a later settings
    /// reapply goes back to if it cannot be applied (WIN-FIX-3). `None` when
    /// the file could not be read.
    pub snapshot: Option<AppSettings>,
}

/// The BirdoShield flag a connect body may carry, given the stored preference
/// AND the user's Custom DNS servers (PR #160 review, must-fix 1).
///
/// `build_vpn_config` writes Custom DNS into the tunnel AHEAD of the resolver
/// the server hands back, so with Custom DNS set the filtering resolver is
/// never used: posting `dnsFiltering:true` then makes the backend allocate a
/// resolver this device will not route through, while the session runs
/// unfiltered. ONE rule, applied here (the wire) and mirrored by the
/// `customDnsActive` gate in `VpnSettings.tsx` (the row), so the toggle can
/// never claim protection the tunnel does not have. The precedence itself —
/// Custom DNS wins — is the same one Mobile's
/// `WireGuardConfigBuilder.resolveDnsServers` applies; the owner decides the
/// rule once and both clients follow it. `build_vpn_config`'s own
/// `!d.is_empty()` check is the twin of the emptiness test here.
pub(crate) fn effective_dns_filtering(dns_filtering: bool, custom_dns: Option<&[String]>) -> bool {
    let custom_dns_active = custom_dns.is_some_and(|d| !d.is_empty());
    dns_filtering && !custom_dns_active
}

/// What [`apply_vpn_settings`] logs when settings.json cannot be read
/// (MR-1943). The old line said the fallback had switched stealth and
/// post-quantum off, which was true.
const UNREADABLE_SETTINGS_FALLBACK: &str = "Failed to load VPN settings; using the default \
     settings (post-quantum on, lockdown at its platform default) and keeping any \
     protection the session on record has";

/// The settings a connect runs on for a load of settings.json, and the
/// snapshot a failed reapply goes back to (`None` unless they are the file's).
///
/// MR-1943: a file that cannot be read gives the DEFAULTS. That covers an
/// antivirus, backup or EDR agent holding it, an ACL change, bytes that are
/// not UTF-8, JSON in neither the signed nor the legacy format, and a config
/// path that does not resolve. It is the rule Rust already follows for a file
/// it cannot verify (`settings::Loaded::Unverified`) or has quarantined:
/// post-quantum ON and, on Windows, lockdown ON. Such a file used to give
/// post-quantum, lockdown and stealth all OFF. Nothing objected to that
/// downgrade, because `enforce_requested_protection` checks only what was
/// requested. Auto-reconnect kept it for the rest of the session, and any
/// process of this user could cause it by making the file unparseable, which
/// gets past the HMAC.
///
/// Upgrade-only: the session on record (`live`) keeps its stealth,
/// post-quantum and BirdoShield. A server switch or a settings reapply that
/// meets a transient read error must not strip a live session of a protection
/// the user turned on. No flag ends up below its default. Everything else
/// takes its default (no custom DNS, no LAN sharing, no kill-switch
/// exceptions, automatic MTU), the restrictive side of each; the next connect
/// reads the file again.
///
/// AUD-DOC-18 (review of #446): `loaded` says whether the settings are the
/// file's own. The stand-in defaults of a file that cannot be verified right
/// now are not, so they are no snapshot either: a reapply whose rebuild read
/// them (the file became unverifiable after the reapply's own check) is then
/// reported by the MR-1943 check (`reapply_vpn_settings`), never Applied.
fn settings_in_force(
    loaded: Result<(AppSettings, bool), String>,
    live: Option<&ReconnectInfo>,
) -> (AppSettings, Option<AppSettings>) {
    match loaded {
        Ok((settings, own)) => {
            let snapshot = own.then(|| settings.clone());
            (settings, snapshot)
        }
        Err(e) => {
            tracing::warn!("{} ({})", UNREADABLE_SETTINGS_FALLBACK, e);
            let mut settings = AppSettings::default();
            if let Some(live) = live {
                settings.stealth_mode |= live.stealth_mode;
                settings.quantum_protection |= live.quantum_protection;
                settings.dns_filtering |= live.dns_filtering;
            }
            (settings, None)
        }
    }
}

/// Read VPN-related settings and configure WFP split tunneling / local network sharing.
pub(super) async fn apply_vpn_settings(app: &AppHandle) -> VpnSettings {
    // Rust's own read (round 6 of the review of #222): an unverifiable file
    // gives the defaults this session runs on — post-quantum and, on Windows,
    // lockdown ON — where `get_settings`, the UI's read, refuses it. A file
    // that cannot be read at all gives them too ([`settings_in_force`]).
    // Neither is a snapshot of the user's settings (AUD-DOC-18).
    let live = app.state::<AutoReconnectService>().current_info().await;
    let (settings, snapshot) =
        settings_in_force(load_session_settings_off_runtime(app).await, live.as_ref());
    let AppSettings {
        custom_dns,
        local_network_sharing,
        split_tunneling_enabled,
        split_tunnel_apps,
        wireguard_mtu: custom_mtu,
        wireguard_port: custom_port,
        stealth_mode,
        quantum_protection,
        dns_filtering,
        // Lockdown (always-on kill switch). The SETTING defaults ON on
        // Windows (AppSettings::default, desktop #34) and is user-switchable
        // in Settings; an unreadable settings file gives that default too
        // (MR-1943). See wfp::LOCKDOWN_MODE (D-21).
        lockdown_mode,
        ..
    } = settings;
    // The PREFERENCE (after the Custom DNS rule). The fleet gate is applied
    // where the flag goes on the wire (`session::attempt`, the auto-reconnect
    // re-dial), so the session on record keeps the user's choice and each
    // request reads the gate as it is then.
    let dns_filtering = effective_dns_filtering(dns_filtering, custom_dns.as_deref());

    // The mode of the session being dialled. A session that runs on keeps its
    // own ([`reapply_kill_switch_settings`], `session::fail_connect`).
    #[cfg(target_os = "windows")]
    crate::vpn::wfp::set_lockdown_mode(lockdown_mode);
    #[cfg(not(target_os = "windows"))]
    let _ = lockdown_mode;
    apply_exceptions(
        custom_dns.as_deref(),
        local_network_sharing,
        split_tunneling_enabled,
        split_tunnel_apps,
    )
    .await;

    VpnSettings {
        custom_dns,
        local_network_sharing,
        custom_mtu,
        custom_port,
        stealth_mode,
        quantum_protection,
        dns_filtering,
        snapshot,
    }
}

/// The kill switch's exceptions, process-wide: the LAN, on Linux the user's own
/// name servers there and, on Windows, the excepted apps.
async fn apply_exceptions(
    custom_dns: Option<&[String]>,
    local_network_sharing: bool,
    split_tunneling_enabled: bool,
    split_tunnel_apps: Vec<String>,
) {
    // Mirror Local Network Sharing to the kill switch on every platform, so an
    // engaged block still permits the LAN when the user asked for that. Lives
    // here rather than at the connect sites so a settings CHANGE takes effect
    // too, matching the Windows call directly below.
    crate::commands::killswitch::set_lan_sharing(local_network_sharing);
    // The Linux block lets the LAN out but no lookup, except to these.
    // Windows' DNS guard has them from the session itself.
    #[cfg(target_os = "linux")]
    crate::commands::killswitch::set_lan_resolvers(custom_dns.unwrap_or_default());
    #[cfg(not(target_os = "linux"))]
    let _ = custom_dns;
    #[cfg(target_os = "windows")]
    {
        crate::vpn::wfp::set_local_network_sharing(local_network_sharing);
        if split_tunneling_enabled && !split_tunnel_apps.is_empty() {
            crate::vpn::wfp::set_split_tunnel_apps(split_tunnel_apps).await;
        } else {
            crate::vpn::wfp::set_split_tunnel_apps(vec![]).await;
        }
    }
    #[cfg(not(target_os = "windows"))]
    let _ = (split_tunneling_enabled, split_tunnel_apps);
}

/// Bring the kill switch's process-wide settings back in line with the
/// settings file, and rebuild a block in force with them (WIN3-005).
///
/// Every connect attempt applies its settings' kill-switch side — the
/// exceptions, LAN sharing, lockdown — process-wide before it dials
/// ([`apply_vpn_settings`]). A reapply that failed and was reverted left the
/// FAILED values there: an app the user had just excepted, which the file and
/// the UI now say is not, got out on the physical NIC through the next block.
/// A block in force now (lockdown holds one for the whole session) is rebuilt
/// at once; any later one reads the restored values.
///
/// Not the lockdown mode itself: that belongs to the session. One that was
/// kept has its own back already (`session::fail_connect`), which need not be
/// the saved one: an OFF is saved for the next connection, and a change that
/// is owed is not in force yet. Every dial sets its own.
///
/// The rebuild is the failed rebuild's own (REVIEW-WIN4-001): under the commit
/// lock, and only while its `epoch` is current, the `fail_connect` pattern. A
/// Disconnect that landed first moved the epoch, and the rebuild is skipped;
/// one that lands after waits for it and disarms after. Unserialised, a pfctl
/// or iptables load finishing after the Disconnect's `disarm` left the
/// block-all in force with no session (macOS, Linux). The process-wide values
/// are set either way: they only describe the file.
async fn reapply_kill_switch_settings(app: &AppHandle, epoch: Option<u64>) {
    let live = app.state::<AutoReconnectService>().current_info().await;
    let (saved, _) = settings_in_force(load_session_settings_off_runtime(app).await, live.as_ref());
    apply_exceptions(
        saved.custom_dns.as_deref(),
        saved.local_network_sharing,
        saved.split_tunneling_enabled,
        saved.split_tunnel_apps,
    )
    .await;
    rebuild_block_for(
        &app.state::<VpnManager>(),
        epoch,
        crate::commands::killswitch::platform_is_blocking,
        crate::commands::killswitch::activate_killswitch,
    )
    .await;
}

/// The second half of [`reapply_kill_switch_settings`], apart from the
/// `AppHandle` so a test can drive it (REVIEW-WIN3-013): under the commit
/// lock, and only while `epoch` is current, rebuild the block in force
/// (`is_blocking`) with `rebuild`. Returns whether it did.
async fn rebuild_block_for<B, F, Fut, T>(
    vm: &VpnManager,
    epoch: Option<u64>,
    is_blocking: B,
    rebuild: F,
) -> bool
where
    B: FnOnce() -> bool,
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<T, String>>,
{
    let _commit = vm.lock_commit().await;
    if !epoch.is_some_and(|epoch| vm.is_current(epoch)) || !is_blocking() {
        return false;
    }
    if let Err(e) = rebuild().await {
        tracing::warn!(
            "Could not rebuild the kill switch's block with the restored settings: {}",
            e
        );
    }
    true
}

fn stealth_failed(detail: impl AsRef<str>) -> IpcError {
    IpcError::new(IpcErrorCode::StealthFailed, detail)
}

/// MR-826: where the Stealth server sends the WireGuard traffic: the host and
/// the port of the server's WireGuard endpoint. A host that is not an IPv4
/// address ends the Stealth start, so no name ever reaches xray (MR-2135). So
/// does an endpoint without a readable port: the app does not guess one. The
/// errors name no address, because they reach release logs (P6-CLI-D-03).
fn stealth_wireguard_target(
    endpoint: Option<&str>,
    custom_port: &str,
) -> Result<(std::net::Ipv4Addr, u16), IpcError> {
    let endpoint =
        endpoint.ok_or_else(|| stealth_failed("No WireGuard endpoint in server response"))?;
    let host = parse_endpoint_ip(endpoint).ok_or_else(|| {
        stealth_failed("Invalid WireGuard endpoint in server response: not an IPv4 address")
    })?;
    let port = dialable_wireguard_port(custom_port)
        .or_else(|| {
            let (_, port) = endpoint.rsplit_once(':')?;
            port.parse::<u16>().ok().filter(|port| *port != 0)
        })
        .ok_or_else(|| {
            stealth_failed("Invalid WireGuard endpoint in server response: no readable port")
        })?;
    Ok((host, port))
}

/// What xray is started with, from a response that carries Stealth parameters.
/// xray connects to the Stealth endpoint, which is also the only relay the
/// kill switch permits (`session::stealth_relay`). The WireGuard endpoint is
/// only what the Stealth server is asked to reach (MR-826).
pub(crate) fn stealth_config(
    response: &ConnectResponse,
    custom_port: &str,
) -> Result<crate::vpn::xray::XrayConfig, IpcError> {
    // SEC: Validate all Xray parameters from the server response before use.
    // A compromised or MitM'd server could send malformed values to crash the client.
    let uuid = response.xray_uuid.clone().unwrap_or_default();
    let public_key = response.xray_public_key.clone().unwrap_or_default();
    let short_id = response.xray_short_id.clone().unwrap_or_default();
    let sni = response
        .xray_sni
        .clone()
        .unwrap_or_else(|| "www.microsoft.com".to_string());
    // The stealth tunnel wraps WireGuard UDP in a dokodemo-door → VLESS stream.
    // XTLS Vision (xtls-rprx-vision) is TCP-ONLY and silently drops the UDP
    // RETURN path → the classic "upload works, ~0 download" stealth bug. A
    // UDP-carrying VLESS tunnel MUST use an empty flow. Force it here regardless
    // of the server's advertised xrayFlow (mirrors the Android XrayManager fix
    // shipped in v1.3.30 / mobile #108).
    let _server_flow = response.xray_flow.clone(); // intentionally ignored
    let flow = String::new();

    // UUID: RFC 4122 format
    if uuid.is_empty()
        || uuid.len() != 36
        || !uuid.chars().all(|c| c.is_ascii_hexdigit() || c == '-')
    {
        return Err(stealth_failed("Invalid Xray UUID format from server"));
    }
    // Public key: the X25519 Reality public key, as `xray x25519` emits it —
    // 43 chars of UNPADDED BASE64URL, not hex.
    //
    // This validator previously required `is_ascii_hexdigit()`, which every real
    // key fails: they contain `-`, `_` and letters outside a-f. Verified against
    // the live fleet, e.g. `ZUBWf8z7esYVrRZy4XaYJ02f6OnlKjOVaPf07_mahTo`.
    // So stealth mode was rejected CLIENT-SIDE for every node on every desktop
    // platform — the feature has never worked here, while Android accepts
    // base64url and works fine.
    //
    // Hex is still accepted so an older/alternate encoding cannot regress.
    let is_b64url_key = public_key.len() == 43
        && public_key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    let is_hex_key = public_key.len() <= 64 && public_key.chars().all(|c| c.is_ascii_hexdigit());
    if public_key.is_empty() || !(is_b64url_key || is_hex_key) {
        return Err(stealth_failed(
            "Invalid Xray public key format from server (expected 43-char base64url or hex)",
        ));
    }
    // Short ID: hex string, max 16 chars (8 bytes)
    if short_id.len() > 16 || !short_id.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(stealth_failed(
            "Invalid Xray shortId format from server (expected ≤16 hex chars)",
        ));
    }
    // SNI: valid domain name characters only, reasonable length
    if sni.is_empty()
        || sni.len() > 253
        || !sni
            .chars()
            .all(|c| c.is_alphanumeric() || c == '.' || c == '-')
    {
        return Err(stealth_failed("Invalid Xray SNI format from server"));
    }
    // Flow: allowlisted values only
    const ALLOWED_FLOWS: &[&str] = &["xtls-rprx-vision", "xtls-rprx-vision-udp", ""];
    if !ALLOWED_FLOWS.contains(&flow.as_str()) {
        return Err(stealth_failed(format!(
            "Unsupported Xray flow type '{}' from server",
            flow
        )));
    }

    let endpoint = response.xray_endpoint.clone().ok_or_else(|| {
        stealth_failed("Server indicated stealth mode but provided no Xray endpoint")
    })?;
    let (wg_host, wg_port) = stealth_wireguard_target(response.endpoint.as_deref(), custom_port)?;
    if parse_endpoint_ip(&endpoint) != Some(wg_host) {
        tracing::info!("Stealth: the WireGuard server is not the Stealth server");
    }

    Ok(crate::vpn::xray::XrayConfig {
        endpoint,
        uuid,
        public_key,
        short_id,
        sni,
        flow,
        wg_host,
        wg_port,
    })
}

/// Phase 1 helper: Start Xray Reality stealth tunnel if the server provided config.
/// Returns the local `127.0.0.1:<port>` endpoint for WireGuard to route through.
pub(crate) async fn start_stealth_tunnel(
    app: &AppHandle,
    response: &ConnectResponse,
    custom_port: &str,
) -> Result<Option<String>, IpcError> {
    if !response.stealth_enabled.unwrap_or(false) || response.xray_endpoint.is_none() {
        return Ok(None);
    }
    let xray_config = stealth_config(response, custom_port)?;

    let app_data_dir = app
        .path()
        .app_data_dir()
        .map_err(|e| stealth_failed(format!("Failed to get app data dir: {}", e)))?;

    let xray_manager: tauri::State<'_, XrayManager> = app.state();
    match xray_manager.start(&app_data_dir, &xray_config).await {
        Ok(local_port) => {
            tracing::info!(
                "Xray Reality tunnel active, WireGuard will use 127.0.0.1:{}",
                local_port
            );
            Ok(Some(format!("127.0.0.1:{}", local_port)))
        }
        Err(e) => {
            tracing::error!("Failed to start Xray Reality tunnel: {}", e);
            // SEC: Do NOT silently fall back — user explicitly requested stealth mode.
            // Connecting without stealth would expose VPN traffic to DPI.
            Err(stealth_failed(format!(
                "Stealth Mode couldn't start: {}. Not connecting, so your traffic isn't sent \
                 unprotected.",
                e
            )))
        }
    }
}

/// Phase 2 helper: derive the BirdoPQ (ML-KEM-1024) post-quantum PSK if the server supports it.
///
/// IMPORTANT: A previous version of this function called `derive_hybrid_psk()` which
/// mixed in client-only random entropy. That entropy never reaches the server, so the
/// PSK derived here could never match the PSK the server's WireGuard peer was configured
/// with. The handshake completed at the noise level on each side independently, but
/// every transport packet failed authentication — producing the classic
/// "tunnel up, packets out, no packets in, no IP reachable" symptom.
///
/// AUDIT-C1: Derive WireGuard PSK, preferring genuine bilateral PQ.
///
/// Order of preference:
///   1. BirdoPQ v1 ML-KEM-1024 — decapsulate the server-supplied ciphertext
///      with the secret of THIS connect's `PqSession` (one keypair per
///      connect request, consumed here, never stored). Post-quantum on the
///      app-to-API leg only, not a complete "record now, decrypt later"
///      defence: the relay leg is classical TLS and multi-hop's middle leg
///      has no PQ PSK (`vpn::birdo_pq` module docs).
///   2. If the server enabled quantum mode but decapsulation fails, abort
///      (`pq_failed`). MR-2417: if the server's key-confirmation tag does not
///      match the derived key, abort with `pq_key_mismatch` instead: an
///      accurate error, where the mismatch used to surface as a WireGuard
///      handshake that never completed ("try another location").
///   3. Server-provided classical PSK (TLS-delivered random; not HNDL-safe).
///   4. None — connection runs without PSK.
///
/// The selected mode is latched in `vpn::birdo_pq` so the UI can render the
/// real protection level instead of a no-op toggle indicator.
pub(crate) fn derive_quantum_psk(
    response: &ConnectResponse,
    pq_session: Option<crate::vpn::birdo_pq::PqSession>,
) -> Result<Option<Zeroizing<String>>, IpcError> {
    // 1) True bilateral PQ — only succeeds when server returned a ciphertext
    //    AND we have a local keypair AND decapsulation produced a PSK (and,
    //    when the server sent one, its key-confirmation tag matched).
    match crate::vpn::birdo_pq::try_decapsulate(response, pq_session) {
        Ok(Some(psk)) => return Ok(Some(psk)),
        // MR-2417: no PSK was derived, so there is none to use; never the
        // server's classical PSK either.
        Err(crate::vpn::birdo_pq::KeyMismatch) => {
            crate::vpn::birdo_pq::record_disabled();
            return Err(IpcError::pq_key_mismatch());
        }
        Ok(None) => {}
    }

    if response.quantum_enabled.unwrap_or(false) {
        crate::vpn::birdo_pq::record_disabled();
        return Err(IpcError::new(
            IpcErrorCode::PqFailed,
            "Post-quantum key exchange failed after the server enabled BirdoPQ. Connection aborted to prevent a silent downgrade.",
        ));
    }

    // 2) Fall back to the server's classical preshared_key when present.
    //    (No downgrade warning is possible here: quantum_enabled == true was
    //    already handled above by aborting the connection fail-closed.)
    if response.preshared_key.is_some() {
        crate::vpn::birdo_pq::record_server_provided();
        // Three copies exist on this path, and the caller must wipe all three:
        // the response's own (moved into `VpnConfig` by `build_vpn_config`),
        // this `Zeroizing` clone, and the copy the caller assigns over the
        // config's field — which DISPLACES the first. See the connect sites:
        // a bare `config.preshared_key = Some(..)` frees the displaced String
        // un-wiped, because `VpnConfig::drop` only wipes what is in the field
        // at drop time.
        return Ok(response.preshared_key.clone().map(Zeroizing::new));
    }

    // 3) No PSK at all.
    crate::vpn::birdo_pq::record_disabled();
    Ok(None)
}

/// `stealthUnavailableReason` for a plan without Stealth Mode: the one reason
/// a connect that asked for it goes on without ([`stealth_not_in_plan`]).
const REASON_NOT_IN_PLAN: &str = "entitlement";

/// This connect asked for Stealth Mode, and the server made it without, for
/// the plan. The saved switch outlives the plan it was turned on with, so a
/// refusal here left a user whose plan had ended with no connection at all.
/// The session goes on without Stealth Mode, and it says so
/// (`VpnStatus::stealth_not_in_plan`, a banner on Home). The switch stays as it
/// was saved: it counts again with a plan that has it.
///
/// Only for this answer, word for word: `stealthEnabled: false` with
/// `entitlement` beside it. A server with none to give (`unconfigured`), a
/// reason this build does not know, one that is not a string, or none at all
/// is refused by [`enforce_requested_protection`].
pub(crate) fn stealth_not_in_plan(response: &ConnectResponse, stealth_mode: bool) -> bool {
    stealth_mode
        && response.stealth_enabled == Some(false)
        && response.stealth_unavailable_reason.as_deref() == Some(REASON_NOT_IN_PLAN)
}

/// Fail closed if the user requested a protected mode but the backend response
/// did not enable that mode. This prevents silent downgrade paths in normal
/// connect, quick-connect, multi-hop, and auto-reconnect.
///
/// Stealth Mode counts as enabled only with an endpoint to run it to: without
/// one `start_stealth_tunnel` starts nothing. The one way on without it is
/// [`stealth_not_in_plan`], which the user is told.
pub(crate) fn enforce_requested_protection(
    response: &ConnectResponse,
    stealth_mode: bool,
    quantum_protection: bool,
) -> Result<(), IpcError> {
    let stealth = response.stealth_enabled.unwrap_or(false) && response.xray_endpoint.is_some();
    if stealth_mode && !stealth && !stealth_not_in_plan(response, stealth_mode) {
        return Err(stealth_failed(
            "Stealth mode was requested but the server did not enable it. Connection aborted to prevent a silent downgrade.",
        ));
    }

    if quantum_protection && !response.quantum_enabled.unwrap_or(false) {
        crate::vpn::birdo_pq::record_disabled();
        return Err(IpcError::new(
            IpcErrorCode::PqFailed,
            "Post-quantum protection was requested but the server did not enable it. Connection aborted to prevent a silent downgrade.",
        ));
    }

    Ok(())
}

/// Check if the current process has administrator privileges.
/// The frontend calls this on mount to show a warning banner if not elevated.
#[tauri::command]
pub fn get_admin_status() -> bool {
    crate::utils::elevation::is_elevated()
}

/// Connect to a VPN server (or switch to it from a live session).
///
/// ADAPTIVE TRANSPORT, cancellation, the switch guard and the failure states
/// all live in `session::connect_session`. A `disconnect_vpn` while this is in
/// flight makes it resolve with `cancelled` (contract §3.1).
///
/// `origin` (MR-2390, optional): who chose `serverId`. The UI sends it on
/// every connect, as it records it (MR-2492): `"automatic"` when the client
/// chose the server (its fastest-server rule, or a server Rust's quick
/// connect picked), `"user"` otherwise. Anything but `"automatic"`, or
/// nothing, is the user's pick (`SelectionOrigin::from_ipc`). It decides how
/// far the session may move if that server leaves the pool.
#[tauri::command]
pub async fn connect_vpn(
    #[allow(non_snake_case)] serverId: String,
    origin: Option<String>,
    app: AppHandle,
) -> Result<bool, IpcError> {
    connect_session(
        &app,
        ConnectTarget::SingleHop {
            server_id: serverId,
            origin: SelectionOrigin::from_ipc(origin.as_deref()),
        },
    )
    .await
    .map(|()| true)
}

/// Disconnect from VPN. Valid in EVERY state (contract §3.1): it cancels an
/// in-flight connect, stops auto-reconnect, tears the tunnel down and releases
/// the kill-switch block, always-on included.
#[tauri::command]
pub async fn disconnect_vpn(app: AppHandle) -> Result<bool, IpcError> {
    end_session(&app, EndReason::UserDisconnect).await;
    tracing::info!("VPN disconnected");
    Ok(true)
}

/// `get_vpn_status` and the `vpn-status-changed` payload (contract §1).
///
/// camelCase on the wire, the v2 fields included (`killSwitchBlocking`,
/// `reconnectAttempt`, `reconnectMax`, `serverId`, `multiHop`, `seq`,
/// `phase`, `error`), as the pre-v2 fields always were. The `error` payload
/// itself keeps the contract's `IpcError` shape.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VpnStatus {
    pub state: &'static str,
    pub phase: Option<ConnectPhase>,
    pub reconnect_attempt: Option<u32>,
    pub reconnect_max: Option<u32>,
    pub kill_switch_blocking: bool,
    /// MR-3622: the session has ended and takes the block with it
    /// (`PublishedStatus::block_end`). The lift is not over yet, so the UI says
    /// nothing of the block.
    pub kill_switch_ending: bool,
    /// The same, and the block is gone. The UI says so.
    pub kill_switch_lifted: bool,
    /// The mode the session has, not the saved switch: the block stays up while
    /// connected (`PublishedStatus::kill_switch_always_on`).
    pub kill_switch_always_on: bool,
    /// MR-3329: the block is the one this start put back after a run that did
    /// not end normally (macOS). The UI asks the user while it is set.
    pub kill_switch_held_over: bool,
    pub error: Option<IpcError>,
    pub server_id: Option<String>,
    /// MR-2569: who chose `server_id`, `"user"` or `"automatic"` (the word
    /// `connect_vpn`'s `origin` takes), null with no server. The UI records a
    /// server Rust moved the session to under THIS origin, so a location the
    /// user picked stays the user's and never leaves its country later.
    pub server_origin: Option<&'static str>,
    pub multi_hop: Option<MultiHopStatus>,
    /// Non-null only on the `error` status that ended an auto-reconnect
    /// recovery (REVIEW-WIN-009); see `manager::GaveUp`.
    pub gave_up: Option<GaveUp>,
    pub seq: u64,

    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub connected_at: Option<String>,
    pub server_name: Option<String>,
    /// This session goes through the Stealth helper, and the helper runs.
    pub stealth_active: bool,
    /// Stealth Mode was asked for and this session runs without it, because
    /// the plan does not include it (`SessionLabel::stealth_not_in_plan`).
    /// Home says so while connected.
    pub stealth_not_in_plan: bool,
    pub quantum_active: bool,
    pub pq_mode: crate::vpn::birdo_pq::PqMode,

    /// What is wrong with DNS right now, one short human sentence each.
    ///
    /// Populated on ALL THREE platforms, and empty whenever there is nothing
    /// wrong. Windows (W1-007): the tunnel interface's resolvers could not be
    /// set (protected, but names will not resolve), or an adapter an OLDER
    /// build parked could not be verifiably put back. Leaking DNS is not on
    /// the list because it cannot happen while connected: the DNS guard is
    /// part of every connect, and a connect whose guard cannot be installed
    /// fails. Neither entry is visible anywhere else, and rendering a
    /// Connected badge over either is rendering reassurance from missing data.
    ///
    /// This was hard-coded `Vec::new()` off Windows while the macOS and Linux
    /// restore passes were computing exactly this value and sending it only to
    /// `tracing::error!` — telling a user whose DNS had just failed to come back
    /// to go and read a log file they cannot fetch, because they have no DNS.
    /// Windows reads the machine-state owner's degradation map; macOS and Linux
    /// read what `dns_journal::settle` published, which is the same choke point
    /// that decides whether the restore journal may be deleted, so the banner
    /// and the record can never disagree.
    ///
    /// Excludes interfaces merely recorded-but-absent (unplugged, or a network
    /// service the user deleted): those are retained in the record so they can
    /// be restored on re-attach, but there is no fault to report and nothing the
    /// user could do about one.
    pub dns_degraded: Vec<String>,

    /// Connected, and something other than BirdoVPN was seen answering website
    /// names, usually a second VPN (`vpn::name_watch`). `false` means not
    /// seen, never that the lookups are protected.
    pub names_elsewhere: bool,
}

/// The one status builder: `get_vpn_status` and the event emitter both call
/// it, so a poll and an event can never disagree on shape. The state part is
/// ONE published snapshot (see `PublishedStatus`); the rest is data.
///
/// It answers from snapshots and NEVER waits on the operation lock, the
/// tunnel or the stealth transport (WIN-FIX-3 P0): a status that queued behind
/// the engine is what turned one stalled tunnel into a dead UI.
/// `update_stats` and `is_running_now` skip a refresh rather than wait.
pub(crate) async fn build_vpn_status(
    vpn_manager: &VpnManager,
    xray_manager: &XrayManager,
) -> VpnStatus {
    vpn_manager.update_stats().await;
    let published = vpn_manager.published();
    let stats = vpn_manager.get_stats().await;
    let (reconnect_attempt, error) = match &published.state {
        ConnectionState::Reconnecting {
            attempt,
            last_error,
        } => (Some(*attempt), last_error.clone()),
        ConnectionState::Error(error) => (None, Some(error.clone())),
        _ => (None, None),
    };

    let connected = published.state == ConnectionState::Connected;
    VpnStatus {
        names_elsewhere: connected && crate::vpn::name_watch::answered_elsewhere(),
        state: published.state.wire_name(),
        phase: published.phase,
        reconnect_attempt,
        reconnect_max: published.reconnect_max,
        kill_switch_blocking: published.kill_switch_blocking,
        kill_switch_ending: published.block_end == Some(BlockEnd::Going),
        kill_switch_lifted: published.block_end == Some(BlockEnd::Gone),
        kill_switch_always_on: published.kill_switch_always_on,
        kill_switch_held_over: published.kill_switch_held_over,
        error,
        server_id: published.server_id,
        server_origin: published.server_origin.map(SelectionOrigin::as_str),
        multi_hop: published.multi_hop,
        gave_up: published.gave_up,
        seq: published.seq,
        bytes_sent: stats.bytes_sent,
        bytes_received: stats.bytes_received,
        connected_at: stats.connected_at.map(|t| t.to_rfc3339()),
        server_name: stats.server_name,
        stealth_active: published.over_stealth && xray_manager.is_running_now(),
        stealth_not_in_plan: published.stealth_not_in_plan,
        quantum_active: crate::vpn::birdo_pq::current_mode()
            == crate::vpn::birdo_pq::PqMode::Bilateral,
        pq_mode: crate::vpn::birdo_pq::current_mode(),
        #[cfg(target_os = "windows")]
        dns_degraded: crate::vpn::win_machine_state::degradation_report(),
        #[cfg(not(target_os = "windows"))]
        dns_degraded: crate::vpn::dns_journal::degradation_report(),
    }
}

/// Get current VPN connection status
#[tauri::command]
pub async fn get_vpn_status(
    vpn_manager: State<'_, VpnManager>,
    xray_manager: State<'_, XrayManager>,
) -> Result<VpnStatus, IpcError> {
    Ok(build_vpn_status(&vpn_manager, &xray_manager).await)
}

/// Get VPN connection statistics
#[tauri::command]
pub async fn get_vpn_stats(
    vpn_manager: State<'_, VpnManager>,
) -> Result<ConnectionStats, IpcError> {
    vpn_manager.update_stats().await;
    let stats = vpn_manager.get_stats().await;

    // Calculate uptime
    let uptime_seconds = stats
        .connected_at
        .map(|t| {
            chrono::Utc::now()
                .signed_duration_since(t)
                .num_seconds()
                .max(0) as u64
        })
        .unwrap_or(0);

    Ok(ConnectionStats {
        bytes_in: stats.bytes_received,
        bytes_out: stats.bytes_sent,
        packets_in: stats.packets_received,
        packets_out: stats.packets_sent,
        uptime_seconds,
        // The last handshake's round trip to the relay (W1-002/W1-026): a real
        // measurement, `null` until the session has one.
        current_latency_ms: stats.latency_ms,
    })
}

/// Quick connect to the best available server
#[tauri::command]
pub async fn quick_connect(
    app: AppHandle,
    api: State<'_, BirdoApi>,
    credentials: State<'_, CredentialStore>,
) -> Result<bool, IpcError> {
    tracing::info!("Quick connect triggered");
    let target = quick_connect_target(&app, &api, &credentials).await?;
    connect_session(&app, target).await.map(|()| true)
}

/// What quick-connect dials: the armed Multi-Hop pair, else the best server.
async fn quick_connect_target(
    app: &AppHandle,
    api: &BirdoApi,
    credentials: &CredentialStore,
) -> Result<ConnectTarget, IpcError> {
    if !crate::utils::elevation::is_elevated() {
        return Err(IpcError::not_elevated());
    }
    // MR-1607: the tray dials with no window, so the consent screen cannot
    // stand in front of it. Refused (and the window brought up, which shows
    // the screen) until the current text is accepted.
    crate::commands::consent::require_consent(app).await?;
    ensure_signed_in(api, credentials).await?;

    // MULTI-HOP HONOURED HERE, NOT IN THE UI.
    //
    // Quick-connect is reached from the tray, the auto-connect-on-launch path and
    // the dashboard button. Every one of them built a SINGLE-HOP tunnel while the
    // Multi-Hop cards stayed on screen showing the entry->exit pair the user had
    // chosen — so the app told them their traffic was leaving from the exit
    // country when it was leaving from the entry. For a feature bought
    // specifically for jurisdictional separation, silently serving the other
    // thing is the worst possible failure: the user cannot detect it, and the
    // client is the only thing that could have told them.
    //
    // The branch lives in Rust rather than in each caller because the tray and
    // the launch path have no UI to gate on, and duplicating it per call site is
    // how it went missing in the first place.
    let settings = load_settings_off_runtime(app)
        .await
        .map_err(IpcError::unknown)?;
    if settings.multi_hop_enabled {
        return match (
            settings.multi_hop_entry_node_id.as_deref(),
            settings.multi_hop_exit_node_id.as_deref(),
        ) {
            (Some(entry), Some(exit)) if !entry.is_empty() && !exit.is_empty() => {
                // P6-CLI-D-03: node ids are connection history — debug only, like
                // every other chosen-node line in this file.
                tracing::debug!(%entry, %exit, "Quick connect: multi-hop armed, delegating");
                Ok(ConnectTarget::MultiHop {
                    entry_id: entry.to_string(),
                    exit_id: exit.to_string(),
                })
            }
            // Armed but incomplete — a node was destroyed, or settings were
            // half-written. REFUSE. Falling through to single-hop here is
            // exactly the silent downgrade this branch exists to prevent, and
            // it would be indistinguishable from success to the user.
            _ => Err(IpcError::unknown(
                "Multi-Hop is enabled but no entry/exit pair is selected. Choose both in \
                 Settings, or turn Multi-Hop off to use a single-hop connection.",
            )),
        };
    }

    let servers = api.get_servers().await.map_err(IpcError::from)?;
    // MR-2390: where each server is, for a move off one deleted later.
    relay_retry::remember(&servers);
    let pick = quick_connect_pick(
        servers,
        settings.preferred_server_id.as_deref(),
        settings.preferred_server_country.as_deref(),
    );
    let (best_server, origin) = match pick {
        QuickPick::Dial { server, origin } => (*server, origin),
        // MR-2513: the tray then brings the window up (main.rs), where the
        // user can choose. Counts only: never the server or its country.
        QuickPick::NotInCountry => {
            tracing::warn!(
                "Quick connect: the user's server is unavailable and no other server in its \
                 country is online; not connecting abroad without a click"
            );
            return Err(IpcError::new(
                IpcErrorCode::ServerUnavailable,
                "Your server is unavailable, and no other server in its country is online. \
                 Choose a server to connect.",
            ));
        }
        QuickPick::NoServer => {
            return Err(IpcError::new(
                IpcErrorCode::ServerUnavailable,
                "No online servers available",
            ));
        }
    };

    // P6-CLI-D-03: the chosen node is connection history. INFO records that a quick
    // connect happened; the node itself only goes to debug.
    tracing::info!("Quick connecting to the preferred or best available server");
    tracing::debug!(
        "Quick connecting to {} ({})",
        best_server.name,
        best_server.id
    );
    Ok(ConnectTarget::SingleHop {
        server_id: best_server.id,
        origin,
    })
}

/// Who chose quick connect's server (MR-2390): the user when it is their own
/// server (`preferred`, which the best-server rule keeps while it is
/// usable), the client otherwise.
pub(crate) fn quick_connect_origin(preferred: Option<&str>, picked: &str) -> SelectionOrigin {
    if preferred == Some(picked) {
        SelectionOrigin::User
    } else {
        SelectionOrigin::Automatic
    }
}

/// What Quick Connect dials when no Multi-Hop pair is armed (MR-2513).
#[derive(Debug)]
pub(crate) enum QuickPick {
    /// This server; `origin` says who chose it. Boxed: a server is over
    /// 200 bytes, and the other variants carry nothing.
    Dial {
        server: Box<crate::api::types::VpnServer>,
        origin: SelectionOrigin,
    },
    /// The user's server cannot be used and no other server in its country
    /// can: nothing is dialled, and the tray shows the window.
    NotInCountry,
    /// No server this plan can use is online.
    NoServer,
}

/// Quick Connect's server (MR-2513). `country` is the country of
/// `preferred` when the user chose it (`preferred_server_country`).
///
///   * The user's server, while it is online and open to this plan, is
///     dialled as theirs (the best-server rule keeps it).
///   * When it cannot be used and its country is the user's, the session
///     stays there by the rule a server leaving the pool moves by
///     (`relay_retry::next`, owner 2026-11-19): the same city first, while the
///     list still names the server, then the best server in the country.
///     Still the user's pick, so a later move stays in the country too. With
///     none, [`QuickPick::NotInCountry`]: nothing abroad without a click.
///     A server gone from the list moves by the saved country alone.
///   * With no country of the user's (no server of their own, or one the
///     client chose), the best server anywhere is the client's pick, as
///     before.
pub(crate) fn quick_connect_pick(
    servers: Vec<crate::api::types::VpnServer>,
    preferred: Option<&str>,
    country: Option<&str>,
) -> QuickPick {
    let usable = |id: &str| {
        servers
            .iter()
            .any(|s| s.id == id && s.is_online && s.accessible)
    };
    let stranded = preferred
        .zip(country.filter(|cc| !cc.trim().is_empty()))
        .filter(|&(id, _)| !usable(id));
    if let Some((id, cc)) = stranded {
        let home = relay_retry::Location {
            country_code: cc.to_string(),
            city: String::new(),
        };
        let user = SelectionOrigin::User;
        return match relay_retry::next(id, &servers, user, Some(&home)) {
            Some(choice) => QuickPick::Dial {
                server: Box::new(choice.server),
                origin: user,
            },
            None => QuickPick::NotInCountry,
        };
    }
    match pick_quick_connect_server(servers, preferred) {
        Some(server) => {
            let origin = quick_connect_origin(preferred, &server.id);
            QuickPick::Dial {
                server: Box::new(server),
                origin,
            }
        }
        None => QuickPick::NoServer,
    }
}

/// Quick-connect node choice (OPEN-WORK K10): the least-loaded node the user
/// can actually use.
///
/// Until 1.4.42 this was `.find(|s| s.is_online)` on the backend's list, which
/// `/vpn/servers` sorts by NAME — so every desktop quick-connect landed on
/// Amsterdam regardless of load, and a free-plan user could be handed a paid
/// node and eat the backend's refusal because `accessible` was never checked.
/// Android (VpnManager.quickConnect) already gates on `isOnline && accessible`
/// and ranks `minByOrNull { load }`; this is the same rule. `load` is the
/// backend's composite score (max of slot% and fresh CPU% once birdo-web K10-A
/// ships; slot% before that), so ranking on it needs no client change later.
///
/// Ties on load go by name, then id (REVIEW-WIN-008), each compared by UTF-16
/// code unit — exactly JavaScript's `<` on strings — so the UI's
/// `pickBestServer` (`src/lib/ipc.ts`) lands on the same node: the Connect
/// button, auto-connect and the tray all agree. Ties used to keep LIST order
/// here while the UI used `localeCompare`, which agreed only while the
/// backend's sort happened to match the user's locale. Every node reports
/// load 0 on an idle fleet, so the tie-break is what decides most picks.
/// Both sides run `fixtures/best_server.json`.
///
/// `preferred` is the server the user last chose (`preferred_server_id`, which
/// the UI mirrors from its own selection). The tray's Quick Connect must dial
/// what the Connect button would, so a preferred node the user can use wins
/// over a less-loaded one; an offline, plan-gated or vanished one falls back to
/// the rule above rather than failing.
///
/// Kept free of Tauri state so it is unit-testable.
pub(crate) fn pick_quick_connect_server(
    servers: Vec<crate::api::types::VpnServer>,
    preferred: Option<&str>,
) -> Option<crate::api::types::VpnServer> {
    let usable: Vec<_> = servers
        .into_iter()
        .filter(|s| s.is_online && s.accessible)
        .collect();
    if let Some(chosen) = preferred.and_then(|id| usable.iter().find(|s| s.id == id)) {
        return Some(chosen.clone());
    }
    usable.into_iter().min_by(|a, b| {
        a.load
            .cmp(&b.load)
            .then_with(|| a.name.encode_utf16().cmp(b.name.encode_utf16()))
            .then_with(|| a.id.encode_utf16().cmp(b.id.encode_utf16()))
    })
}

/// What a live settings reapply came to (contract §3, WIN-FIX-3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReapplyOutcome {
    /// No live session: the saved change applies at the next connect.
    NotConnected,
    /// The live session runs on the new settings.
    Applied,
    /// The new settings could not be applied. The previous ones are saved
    /// back and the session runs on them; the UI re-reads its settings and
    /// says so.
    Reverted,
    /// A change that waited for a reconnect to end could not be applied.
    /// It stays saved, and the session runs on, or is being
    /// reconnected, on the settings it had: the UI still owes it.
    Owed,
}

/// Live-reapply tunnel-affecting settings to the ACTIVE session (mobile parity).
///
/// The frontend persists the change via `save_settings` first, then calls this
/// (debounced). The live tunnel is rebuilt through the SAME connect path as a
/// server switch — `connect_session_for`, which re-reads the fresh settings —
/// so there is no parallel rebuild path to drift, on the transport the session
/// already runs on (`ConnectPurpose::SettingsReapply`).
///
/// WIN-FIX-3: a rebuild that fails is reverted rather than left to strand the
/// user. Live, a switch to a port no relay answers failed its handshake, the
/// Adaptive Transport then tried Stealth (pointless for a settings change),
/// and under lockdown the block held the machine offline in `error` until the
/// user found Disconnect. Now the settings the session connected with
/// (`AutoReconnectService::connected_settings`) are saved back over the
/// tunnel-shaping fields and the session is rebuilt on them — unless it never
/// went down (a failure before the old tunnel was touched keeps it, W1-010).
/// Only if THAT fails does the rebuild end in `error`, with the block held
/// where the kill switch is armed and a working Disconnect, as before.
///
/// `owed` is a change saved while the app was reconnecting, applied
/// now that the tunnel has been up for a while. It is never reverted: the
/// choice was made, and may be a Kill Switch exception taken away. A rebuild
/// that fails leaves it saved and owed, and a session whose tunnel went with
/// it goes back to the auto-reconnect ([`keep_owed_change`]).
#[tauri::command]
pub async fn reapply_vpn_settings(
    app: AppHandle,
    owed: Option<bool>,
) -> Result<ReapplyOutcome, IpcError> {
    let owed = owed.unwrap_or(false);
    let vm = app.state::<VpnManager>();
    if !vm.get_state().await.is_tunnel_active() {
        tracing::debug!("reapply_vpn_settings: no active session — applies at next connect");
        return Ok(ReapplyOutcome::NotConnected);
    }
    let ar = app.state::<AutoReconnectService>();
    let Some(info) = ar.current_info().await else {
        tracing::warn!("reapply_vpn_settings: no stored target — cannot rebuild");
        return Ok(ReapplyOutcome::NotConnected);
    };
    // MR-1943: a file that cannot be read has no change in it to apply. The
    // rebuild would run on `settings_in_force`'s defaults and drop this
    // healthy session's LAN sharing, custom DNS and kill-switch exceptions.
    // The session stays as it is, and the UI offers Retry. AUD-DOC-18: so
    // does a file that cannot be verified right now: its stand-in defaults
    // are no change either, and the rebuild on them was reported Applied.
    //
    // What it reads is the change being attempted: the rebuild reads the same
    // file, and the UI holds its saves while a reapply runs. A revert puts
    // back only what this moved (WIN3-009 item 3).
    let attempted = match load_settings_to_reapply(&app).await {
        Ok(settings) => settings,
        Err(e) => {
            tracing::warn!(
                "reapply_vpn_settings: the settings could not be read or verified — not rebuilding"
            );
            return Err(e);
        }
    };
    let previous = ar.connected_settings().await;

    // P6-CLI-D-03: the node being rebuilt to is connection history.
    tracing::info!("Reapplying VPN settings — rebuilding the tunnel");
    tracing::debug!(
        "Reapplying VPN settings — rebuilding tunnel to {}",
        info.server_id
    );
    let target = ConnectTarget::of(&info);
    let fallback_reason = info
        .fallback_reason
        .as_deref()
        .and_then(known_fallback_reason);
    let purpose = if owed {
        ConnectPurpose::OwedSettings { fallback_reason }
    } else {
        ConnectPurpose::SettingsReapply { fallback_reason }
    };
    let rebuild = connect_session_for(&app, target.clone(), purpose, None).await;
    let error = match rebuild.result {
        // MR-1943: a rebuild whose own settings read failed ran on
        // `settings_in_force`'s defaults and the live session's flags, and
        // stored no snapshot. That is not the change just saved: a Stealth or
        // BirdoShield turned ON would never be in force, and auto-reconnect
        // re-dials from the same record. Report it, so the UI offers Retry.
        // Only while the rebuild is still the session: a Disconnect since
        // clears the snapshot for its own reason.
        Ok(())
            if rebuild.epoch.is_some_and(|epoch| vm.is_current(epoch))
                && ar.connected_settings().await.is_none() =>
        {
            return Err(IpcError::unknown(
                "Settings could not be read; the connection runs on the default settings",
            ));
        }
        Ok(()) => return Ok(ReapplyOutcome::Applied),
        Err(error) => error,
    };
    if owed {
        return keep_owed_change(vm.get_state().await, error, || {
            reapply_kill_switch_settings(&app, rebuild.epoch)
        })
        .await;
    }
    revert_failed_reapply(
        &AppRevert {
            app: &app,
            previous,
            attempted,
            target,
            purpose,
        },
        error,
        rebuild.epoch,
    )
    .await
}

/// The rebuild for a change that was owed failed with `error` and left the
/// session in `state`. The change stays saved.
///
/// Still connected: the old tunnel was never touched, and the session runs on.
/// `refresh_block` rebuilds a block in force with the saved settings, so an
/// app just taken off the exceptions is not let through it any longer.
/// Reconnecting: `session::fail_connect` handed the session back to the
/// auto-reconnect, behind a block made from the saved settings already.
/// Anything else, and the user's own Disconnect, ended the session: the next
/// connect reads the file, and the error says what happened.
async fn keep_owed_change<F, Fut>(
    state: ConnectionState,
    error: IpcError,
    refresh_block: F,
) -> Result<ReapplyOutcome, IpcError>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    if error.code == IpcErrorCode::Cancelled {
        return Err(error);
    }
    match state {
        ConnectionState::Connected => refresh_block().await,
        ConnectionState::Reconnecting { .. } => {}
        _ => return Err(error),
    }
    tracing::warn!(
        "The settings change could not be applied ({:?}) — it stays saved and is tried again",
        error.code
    );
    Ok(ReapplyOutcome::Owed)
}

/// What the revert of a failed reapply does to the world, apart from the
/// `AppHandle` so a test can drive [`revert_failed_reapply`] with the real
/// epoch rules (REVIEW-WIN3-013).
trait RevertSteps {
    /// The settings the session connected with are on record.
    fn have_previous(&self) -> bool;
    async fn session_alive(&self) -> bool;
    /// Save the previous settings back over what the change moved.
    async fn restore(&self) -> Result<(), String>;
    /// The kill switch's process-wide settings from the restored file, and a
    /// block in force rebuilt with them for the attempt of `epoch` (WIN3-005).
    async fn reapply_kill_switch(&self, epoch: Option<u64>);
    /// Rebuild the session on the restored settings as a follow-up of the
    /// attempt of `epoch` (`VpnManager::begin_follow_up`).
    async fn reconnect_following(&self, epoch: u64) -> Result<(), IpcError>;
}

/// The app's [`RevertSteps`].
struct AppRevert<'a> {
    app: &'a AppHandle,
    previous: Option<AppSettings>,
    attempted: AppSettings,
    target: ConnectTarget,
    purpose: ConnectPurpose,
}

impl RevertSteps for AppRevert<'_> {
    fn have_previous(&self) -> bool {
        self.previous.is_some()
    }

    async fn session_alive(&self) -> bool {
        self.app
            .state::<VpnManager>()
            .get_state()
            .await
            .is_tunnel_active()
    }

    async fn restore(&self) -> Result<(), String> {
        let previous = self
            .previous
            .as_ref()
            .ok_or_else(|| "no previous settings on record".to_string())?;
        crate::commands::settings::restore_tunnel_settings(self.app, previous, &self.attempted)
            .await
            .map(drop)
    }

    async fn reapply_kill_switch(&self, epoch: Option<u64>) {
        reapply_kill_switch_settings(self.app, epoch).await;
    }

    async fn reconnect_following(&self, epoch: u64) -> Result<(), IpcError> {
        connect_session_for(self.app, self.target.clone(), self.purpose, Some(epoch))
            .await
            .result
    }
}

/// A reapply's rebuild failed with `error`: go back to the settings the
/// session ran on ([`failed_reapply`]).
///
/// WIN3-002: the rebuild's failure is on screen by now, and the user may
/// have pressed Disconnect or picked another server since. Either one moved
/// the epoch, and then the reconnect begins nothing (`cancelled`): it must
/// never bring back a session the user ended, or a server the user left. A
/// rebuild that never began has nothing to follow up. Past the restore every
/// error says so: the UI re-reads the settings only then (REVIEW-WIN4-004).
async fn revert_failed_reapply<S: RevertSteps>(
    steps: &S,
    error: IpcError,
    rebuild_epoch: Option<u64>,
) -> Result<ReapplyOutcome, IpcError> {
    let plan = failed_reapply(
        error.code == IpcErrorCode::Cancelled,
        steps.have_previous(),
        steps.session_alive().await,
    );
    if plan == FailedReapply::Report {
        return Err(error);
    }
    tracing::warn!(
        "The settings change could not be applied ({:?}) — restoring the previous settings",
        error.code
    );
    if let Err(e) = steps.restore().await {
        tracing::error!("Could not save the previous settings back: {}", e);
        return Err(error);
    }
    steps.reapply_kill_switch(rebuild_epoch).await;
    if plan == FailedReapply::RestoreSettings {
        return Ok(ReapplyOutcome::Reverted);
    }
    let restored = |mut error: IpcError| {
        error.settings_restored = true;
        error
    };
    let Some(rebuild_epoch) = rebuild_epoch else {
        return Err(restored(error));
    };
    steps
        .reconnect_following(rebuild_epoch)
        .await
        .map(|()| ReapplyOutcome::Reverted)
        .map_err(restored)
}

/// What a settings reapply that failed does next (WIN-FIX-3). Pure, so every
/// branch is tested.
#[derive(Debug, PartialEq, Eq)]
enum FailedReapply {
    /// The error stands: a disconnect or a newer connect superseded the
    /// rebuild (it owns the state), or there is nothing to go back to.
    Report,
    /// Save the previous settings back. The rebuild failed before the old
    /// tunnel was touched, so the session still runs on them (W1-010).
    RestoreSettings,
    /// Save the previous settings back and rebuild the session on them.
    RestoreAndReconnect,
}

fn failed_reapply(cancelled: bool, have_previous: bool, session_alive: bool) -> FailedReapply {
    if cancelled || !have_previous {
        FailedReapply::Report
    } else if session_alive {
        FailedReapply::RestoreSettings
    } else {
        FailedReapply::RestoreAndReconnect
    }
}

/// Parse the endpoint IP from a "host:port" string.
/// Returns None if the host part is not a valid IPv4 address (e.g. a hostname).
pub(crate) fn parse_endpoint_ip(endpoint: &str) -> Option<std::net::Ipv4Addr> {
    if endpoint.starts_with('[') {
        // IPv6 [addr]:port — not relevant for WFP IPv4 filters
        return None;
    }
    let host = match endpoint.rfind(':') {
        Some(pos) => &endpoint[..pos],
        None => endpoint,
    };
    host.parse::<std::net::Ipv4Addr>().ok()
}

/// Get subscription status from the API
#[tauri::command]
pub async fn get_subscription_status(
    api: State<'_, BirdoApi>,
    credentials: State<'_, CredentialStore>,
) -> Result<crate::api::types::SubscriptionStatus, IpcError> {
    ensure_signed_in(&api, &credentials).await?;
    api.get_subscription().await.map_err(IpcError::from)
}

/// Fetch the public client configuration (`GET /api/client-config`).
///
/// Unauthenticated on purpose — the payload is the same for every user, so
/// unlike `get_subscription_status` this command does not restore tokens or
/// refuse when signed out.
///
/// Errors are returned as `Err` rather than swallowed into a default here: the
/// CALLER owns the fallback. The frontend keeps the answer it had (unknown,
/// which hides the BirdoShield row, until a fetch first answers; owner
/// 2026-11-13), and Rust's gate keeps its own last answer too
/// (`api::client::note_dns_filtering_gate` runs on a success only; MR-2373:
/// restored at start-up from the last run's, `commands::shield_gate`). A
/// synthesized `dnsFilteringAvailable: false` on a network blip would turn
/// both off over a fetch that said nothing.
#[tauri::command]
pub async fn get_client_config(
    api: State<'_, BirdoApi>,
) -> Result<crate::api::types::ClientConfigResponse, IpcError> {
    api.get_client_config().await.map_err(IpcError::from)
}

/// Get per-user monthly bandwidth usage + cap for the data-usage meter.
/// Distinct from `get_vpn_stats` (local live-tunnel throughput counters).
#[tauri::command]
pub async fn get_usage_stats(
    api: State<'_, BirdoApi>,
    credentials: State<'_, CredentialStore>,
) -> Result<crate::api::types::UsageStats, IpcError> {
    ensure_signed_in(&api, &credentials).await?;
    api.get_usage_stats().await.map_err(IpcError::from)
}

// Multi-hop and port forwarding commands extracted to vpn_multi_hop.rs and vpn_port_forward.rs

/// REVIEW-WIN3-013: the revert of a failed reapply, driven against the real
/// epoch rules (`VpnManager`), where it used to be a source-order pin.
#[cfg(test)]
mod revert_tests {
    use super::*;
    use std::sync::Mutex;

    /// The revert's world: a real manager for the epochs, and a log of what
    /// was asked of it, in order.
    struct World {
        vm: VpnManager,
        previous: bool,
        alive: bool,
        restore_ok: bool,
        /// The user presses Disconnect while the settings are being saved
        /// back: the window REVIEW-WIN3-002 found.
        disconnect_during_restore: bool,
        log: Mutex<Vec<String>>,
    }

    impl World {
        fn new() -> Self {
            Self {
                vm: VpnManager::new(),
                previous: true,
                alive: false,
                restore_ok: true,
                disconnect_during_restore: false,
                log: Mutex::new(Vec::new()),
            }
        }

        fn note(&self, what: impl Into<String>) {
            self.log.lock().unwrap().push(what.into());
        }

        fn log(&self) -> Vec<String> {
            self.log.lock().unwrap().clone()
        }
    }

    impl RevertSteps for World {
        fn have_previous(&self) -> bool {
            self.previous
        }

        async fn session_alive(&self) -> bool {
            self.alive
        }

        async fn restore(&self) -> Result<(), String> {
            self.note("restore");
            if self.disconnect_during_restore {
                self.vm.cancel_in_flight();
            }
            if self.restore_ok {
                Ok(())
            } else {
                Err("the settings file could not be verified".into())
            }
        }

        async fn reapply_kill_switch(&self, epoch: Option<u64>) {
            self.note(format!("kill switch for {epoch:?}"));
        }

        async fn reconnect_following(&self, epoch: u64) -> Result<(), IpcError> {
            match self.vm.begin_follow_up(epoch) {
                Some(_) => {
                    self.note(format!("reconnect after {epoch}"));
                    Ok(())
                }
                None => Err(IpcError::cancelled()),
            }
        }
    }

    fn handshake_failed() -> IpcError {
        IpcError::new(IpcErrorCode::ServerUnreachable, "no handshake")
    }

    /// The old tunnel is gone: the previous settings go back, the kill
    /// switch's side with them, and the session is rebuilt on them as a
    /// follow-up of the rebuild that failed.
    #[tokio::test]
    async fn a_failed_rebuild_is_restored_then_reconnected_as_its_follow_up() {
        let world = World::new();
        let epoch = world.vm.begin_attempt();
        let outcome = revert_failed_reapply(&world, handshake_failed(), Some(epoch)).await;
        assert_eq!(outcome.unwrap(), ReapplyOutcome::Reverted);
        assert_eq!(
            world.log(),
            [
                "restore".to_string(),
                format!("kill switch for Some({epoch})"),
                format!("reconnect after {epoch}"),
            ]
        );
    }

    /// WIN3-002: a Disconnect that lands after the failure is on screen —
    /// here while the settings are saved back — wins. Nothing is reconnected,
    /// the error says the settings were restored (the UI re-reads them), and
    /// it reads as the user's own cancel, not a failure.
    #[tokio::test]
    async fn a_disconnect_after_the_failure_is_never_undone() {
        let world = World {
            disconnect_during_restore: true,
            ..World::new()
        };
        let epoch = world.vm.begin_attempt();
        let error = revert_failed_reapply(&world, handshake_failed(), Some(epoch))
            .await
            .unwrap_err();
        assert_eq!(error.code, IpcErrorCode::Cancelled);
        assert!(error.settings_restored);
        assert!(!world.vm.is_current(epoch));
        assert!(
            !world.log().iter().any(|l| l.starts_with("reconnect")),
            "{:?}",
            world.log()
        );
    }

    /// WIN3-002: the same for a newer connect (the user picked another
    /// server): the revert does not drag the session back.
    #[tokio::test]
    async fn a_newer_connect_after_the_failure_wins() {
        let world = World::new();
        let epoch = world.vm.begin_attempt();
        let newer = world.vm.begin_attempt();
        let error = revert_failed_reapply(&world, handshake_failed(), Some(epoch))
            .await
            .unwrap_err();
        assert_eq!(error.code, IpcErrorCode::Cancelled);
        assert!(
            world.vm.is_current(newer),
            "the newer connect lost its epoch"
        );
    }

    /// The old session never went down (W1-010): the settings and the kill
    /// switch's side go back, and nothing is rebuilt.
    #[tokio::test]
    async fn a_session_that_survived_is_only_restored() {
        let world = World {
            alive: true,
            ..World::new()
        };
        let epoch = world.vm.begin_attempt();
        let outcome = revert_failed_reapply(&world, handshake_failed(), Some(epoch)).await;
        assert_eq!(outcome.unwrap(), ReapplyOutcome::Reverted);
        assert_eq!(
            world.log(),
            [
                "restore".to_string(),
                format!("kill switch for Some({epoch})")
            ]
        );
    }

    /// A rebuild the user cancelled, or one with nothing to go back to,
    /// reports its error and touches nothing; a restore that is refused (an
    /// unverifiable file) reports the rebuild's error, unmarked, and goes no
    /// further; a rebuild that never began has nothing to follow up.
    #[tokio::test]
    async fn nothing_is_restored_or_rebuilt_without_cause() {
        let world = World::new();
        let epoch = world.vm.begin_attempt();
        let error = revert_failed_reapply(&world, IpcError::cancelled(), Some(epoch))
            .await
            .unwrap_err();
        assert_eq!(error.code, IpcErrorCode::Cancelled);
        assert!(!error.settings_restored);
        assert!(world.log().is_empty());

        let world = World {
            previous: false,
            ..World::new()
        };
        let error = revert_failed_reapply(&world, handshake_failed(), Some(epoch))
            .await
            .unwrap_err();
        assert_eq!(error.code, IpcErrorCode::ServerUnreachable);
        assert!(world.log().is_empty());

        let world = World {
            restore_ok: false,
            ..World::new()
        };
        let epoch = world.vm.begin_attempt();
        let error = revert_failed_reapply(&world, handshake_failed(), Some(epoch))
            .await
            .unwrap_err();
        assert_eq!(error.code, IpcErrorCode::ServerUnreachable);
        assert!(!error.settings_restored);
        assert_eq!(world.log(), ["restore"]);

        let world = World::new();
        let error = revert_failed_reapply(&world, handshake_failed(), None)
            .await
            .unwrap_err();
        assert!(error.settings_restored);
        assert_eq!(world.log(), ["restore", "kill switch for None"]);
    }

    /// A change that was owed and could not be applied is never
    /// reverted. It stays owed while there is a session, on the old tunnel
    /// (whose block is rebuilt from the saved settings) or in the hands of the
    /// auto-reconnect. A session that ended, by the user or not, reports the
    /// error and owes nothing.
    #[tokio::test]
    async fn an_owed_change_that_fails_stays_saved_and_owed() {
        let reconnecting = ConnectionState::Reconnecting {
            attempt: 1,
            last_error: None,
        };
        for (state, refreshed) in [(ConnectionState::Connected, 1), (reconnecting.clone(), 0)] {
            let refreshes = std::cell::Cell::new(0);
            let outcome = keep_owed_change(state.clone(), handshake_failed(), || async {
                refreshes.set(refreshes.get() + 1);
            })
            .await;
            assert_eq!(outcome.unwrap(), ReapplyOutcome::Owed, "{state:?}");
            assert_eq!(refreshes.get(), refreshed, "{state:?}");
        }
        for (state, error) in [
            (reconnecting, IpcError::cancelled()),
            (ConnectionState::Connected, IpcError::cancelled()),
            (ConnectionState::Disconnected, handshake_failed()),
            (
                ConnectionState::Error(handshake_failed()),
                handshake_failed(),
            ),
        ] {
            let code = error.code;
            let refreshes = std::cell::Cell::new(0);
            let reported = keep_owed_change(state, error, || async {
                refreshes.set(refreshes.get() + 1);
            })
            .await
            .unwrap_err();
            assert_eq!(reported.code, code);
            assert_eq!(refreshes.get(), 0);
            assert!(!reported.settings_restored, "nothing was saved back");
        }
        assert_eq!(
            serde_json::to_value(ReapplyOutcome::Owed).unwrap(),
            serde_json::json!("owed")
        );

        // The command: an owed change has its own purpose, and returns before
        // the revert, which saves the previous settings back.
        let source = include_str!("vpn.rs").replace('\r', "");
        let command = &source[source.find("pub async fn reapply_vpn_settings(").unwrap()..];
        let command = &command[..command.find("\n}\n").unwrap()];
        let at = |needle: &str| command.find(needle).expect(needle);
        assert!(at("let purpose = if owed {") < at("ConnectPurpose::OwedSettings {"));
        assert!(at("ConnectPurpose::OwedSettings {") < at("connect_session_for("));
        assert!(
            at("    if owed {\n        return keep_owed_change(") < at("revert_failed_reapply(")
        );
        assert!(at("reapply_kill_switch_settings(&app,") < at("revert_failed_reapply("));
    }

    /// The always-on mode is process-wide: the tests that set it take turns,
    /// and leave it as they found it.
    #[cfg(target_os = "windows")]
    static ONE_MODE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    #[cfg(target_os = "windows")]
    struct ModeBackToDefault;
    #[cfg(target_os = "windows")]
    impl Drop for ModeBackToDefault {
        fn drop(&mut self) {
            crate::vpn::wfp::set_lockdown_mode(false);
            crate::commands::killswitch::session_came_up();
        }
    }

    /// A rebuild for a change of the switch that a server switch overtakes, and
    /// the switch then fails. Both had put the saved mode in force before they
    /// dialled; the rebuild put nothing back, because the newer connect owns the
    /// outcome. The session that is kept gets the mode it came up with, so its
    /// status and its block agree. After a fallback that is the ordinary mode.
    #[cfg(target_os = "windows")]
    #[tokio::test]
    async fn a_session_kept_after_two_connects_gets_its_own_mode_back() {
        use crate::commands::killswitch::{self, Fallback};
        use crate::vpn::wfp;
        let _one = ONE_MODE_AT_A_TIME.lock().await;
        let _back = ModeBackToDefault;
        for own in [false, true] {
            wfp::set_lockdown_mode(own);
            killswitch::session_came_up();
            wfp::set_lockdown_mode(!own); // the rebuild, overtaken
            wfp::set_lockdown_mode(!own); // the server switch, which fails
            killswitch::back_to_the_mode_of_the_session();
            assert_eq!(wfp::is_lockdown_mode(), own);
        }
        killswitch::fall_back_to_reactive(Fallback::Standard);
        wfp::set_lockdown_mode(true);
        killswitch::back_to_the_mode_of_the_session();
        assert!(!wfp::is_lockdown_mode(), "it had fallen back");
    }

    /// Always-on turned OFF during a reconnect, then a rebuild that fails
    /// before the old tunnel is touched, in the order it happens: `fail_connect`
    /// keeps the session and puts its own mode back, the change stays saved and
    /// owed, and the block in force is refreshed from the saved settings. The
    /// refresh leaves the mode alone, so the block goes on permitting the
    /// tunnel that carries the session.
    #[cfg(target_os = "windows")]
    #[tokio::test]
    async fn the_block_of_a_kept_session_goes_on_permitting_its_tunnel() {
        use crate::vpn::wfp;
        let _one = ONE_MODE_AT_A_TIME.lock().await;
        let _back = ModeBackToDefault;
        let code = |source: &str| source.replace('\r', "");
        let saved = AppSettings {
            lockdown_mode: false,
            ..AppSettings::default()
        };

        // What `fail_connect` does for a kept session, before it returns.
        let session = code(include_str!("session.rs"));
        let kept = &session[session.find("FailureOutcome::KeepOldSession => {").unwrap()..];
        let kept = &kept[..kept.find("return error;").unwrap()];
        assert!(kept.contains("killswitch::back_to_the_mode_of_the_session();"));
        wfp::set_lockdown_mode(true);

        // The command's step after it, with the refresh's own settings half.
        let outcome = keep_owed_change(ConnectionState::Connected, handshake_failed(), || {
            apply_exceptions(
                saved.custom_dns.as_deref(),
                saved.local_network_sharing,
                saved.split_tunneling_enabled,
                saved.split_tunnel_apps.clone(),
            )
        })
        .await;
        assert_eq!(outcome.unwrap(), ReapplyOutcome::Owed);
        assert!(wfp::is_lockdown_mode(), "the refresh took the saved mode");

        // The refresh sets nothing else before it rebuilds the block, and the
        // block's permit for the tunnel goes by that mode.
        let vpn = code(include_str!("vpn.rs"));
        let refresh = &vpn[vpn.find("async fn reapply_kill_switch_settings(").unwrap()..];
        let refresh = &refresh[..refresh.find("\n}\n").unwrap()];
        assert!(!refresh.contains("lockdown_mode") && !refresh.contains("apply_vpn_settings("));
        assert!(
            refresh.find("apply_exceptions(").unwrap()
                < refresh.find("rebuild_block_for(").unwrap()
        );
        let block = code(include_str!("../vpn/wfp.rs"));
        assert!(block.contains("let lockdown = LOCKDOWN_MODE.load(Ordering::SeqCst);"));
        assert!(block.contains("tunnel_luid: tunnel_luid.filter(|_| lockdown),"));
    }

    /// WIN3-005 / REVIEW-WIN4-001: the block in force is rebuilt with the
    /// restored settings only for the session it was asked for, and under the
    /// commit lock, so a Disconnect's teardown either lands first (and the
    /// rebuild is skipped) or waits for it.
    #[tokio::test]
    async fn the_block_is_rebuilt_only_for_the_current_attempt_under_the_commit_lock() {
        let vm = std::sync::Arc::new(VpnManager::new());
        let epoch = vm.begin_attempt();
        let ok = || async { Ok::<(), String>(()) };

        assert!(rebuild_block_for(&vm, Some(epoch), || true, ok).await);
        assert!(
            !rebuild_block_for(&vm, Some(epoch), || false, ok).await,
            "no block"
        );
        assert!(
            !rebuild_block_for(&vm, None, || true, ok).await,
            "never began"
        );
        vm.cancel_in_flight();
        assert!(
            !rebuild_block_for(&vm, Some(epoch), || true, ok).await,
            "after a Disconnect"
        );

        // A rebuild in progress holds the commit lock: a teardown waits.
        let epoch = vm.begin_attempt();
        let (release, held) = tokio::sync::oneshot::channel::<()>();
        let (started, running) = tokio::sync::oneshot::channel::<()>();
        let rebuilding = {
            let vm = vm.clone();
            tokio::spawn(async move {
                rebuild_block_for(
                    &vm,
                    Some(epoch),
                    || true,
                    move || async move {
                        let _ = started.send(());
                        let _ = held.await;
                        Ok::<(), String>(())
                    },
                )
                .await
            })
        };
        running.await.unwrap();
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), vm.lock_commit())
                .await
                .is_err(),
            "a teardown ran beside the rebuild"
        );
        release.send(()).unwrap();
        assert!(rebuilding.await.unwrap());
        drop(vm.lock_commit().await);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// WIN-FIX-3: a reapply that fails goes back to what the session ran on,
    /// and is rebuilt on it when the old tunnel is gone — never when a
    /// disconnect superseded it, and only with something to go back to.
    #[test]
    fn a_failed_reapply_goes_back_to_the_previous_settings() {
        use FailedReapply::*;
        assert_eq!(failed_reapply(false, true, false), RestoreAndReconnect);
        assert_eq!(failed_reapply(false, true, true), RestoreSettings);
        assert_eq!(failed_reapply(true, true, false), Report);
        assert_eq!(failed_reapply(true, true, true), Report);
        assert_eq!(failed_reapply(false, false, false), Report);

        // The wiring only: what the revert does is driven in
        // `revert_tests` (WIN3-002, WIN3-005).
        let source = include_str!("vpn.rs");
        let body = &source[source.find("pub async fn reapply_vpn_settings(").unwrap()..];
        let body = &body[..body.find("\n}").unwrap()];
        let mut last = 0;
        for needle in [
            // MR-1943: an unreadable file is not rebuilt onto the defaults,
            // nor one that cannot be verified (AUD-DOC-18). What it reads is
            // the change attempted (WIN3-009 item 3).
            "let attempted = match load_settings_to_reapply(&app).await {",
            "ar.connected_settings().await",
            "ConnectPurpose::SettingsReapply {",
            "let rebuild = connect_session_for(&app, target.clone(), purpose, None)",
            // MR-1943: nor is a rebuild that ran on them reported Applied.
            "ar.connected_settings().await.is_none()",
            "Ok(()) => return Ok(ReapplyOutcome::Applied),",
            "revert_failed_reapply(",
            "previous,",
            "attempted,",
            "target,",
            "purpose,",
            "rebuild.epoch,",
        ] {
            let at = body[last..]
                .find(needle)
                .unwrap_or_else(|| panic!("`{needle}` missing or out of order"));
            last += at + needle.len();
        }
        // The app's steps: the reconnect is a FOLLOW-UP of the rebuild's
        // epoch, on the reapply's own purpose (its transport, no stealth
        // retry), and the restore is told what was attempted.
        let steps = &source[source.find("impl RevertSteps for AppRevert<'_> {").unwrap()..];
        let steps = &steps[..steps
            .find(
                "
}",
            )
            .unwrap()];
        for needle in [
            "restore_tunnel_settings(self.app, previous, &self.attempted)",
            "reapply_kill_switch_settings(self.app, epoch).await;",
            "connect_session_for(self.app, self.target.clone(), self.purpose, Some(epoch))",
        ] {
            assert!(steps.contains(needle), "{needle}");
        }
        assert_eq!(
            serde_json::to_value(ReapplyOutcome::Reverted).unwrap(),
            serde_json::json!("reverted")
        );
        assert_eq!(
            serde_json::to_value(ReapplyOutcome::NotConnected).unwrap(),
            serde_json::json!("not_connected")
        );
    }

    /// WIN3-005: a reverted reapply puts the kill switch's side back too —
    /// the globals from the restored file, then the block in force rebuilt
    /// with them (`rebuild_block_for`, driven in `revert_tests`). This pins
    /// the wiring: it needs an `AppHandle`, and the rebuild the real WFP
    /// engine, which a unit test must not touch.
    ///
    /// The lockdown mode is the one setting it leaves alone: the session that
    /// runs on has its own, and the block is rebuilt by it.
    #[test]
    fn a_reverted_reapply_puts_the_kill_switch_settings_back() {
        let source = include_str!("vpn.rs");
        let body = &source[source
            .find("async fn reapply_kill_switch_settings(")
            .unwrap()..];
        let body = &body[..body.find("\n}").unwrap()];
        let mut last = 0;
        assert!(!body.contains("lockdown_mode"), "the session's own");
        assert!(!body.contains("apply_vpn_settings("), "sets the saved mode");
        for needle in [
            "settings_in_force(load_session_settings_off_runtime(app).await, live.as_ref())",
            "apply_exceptions(",
            "saved.custom_dns.as_deref(),",
            "saved.local_network_sharing,",
            "saved.split_tunneling_enabled,",
            "saved.split_tunnel_apps,",
            "rebuild_block_for(",
            "epoch,",
            "crate::commands::killswitch::platform_is_blocking,",
            "crate::commands::killswitch::activate_killswitch,",
        ] {
            let at = body[last..]
                .find(needle)
                .unwrap_or_else(|| panic!("`{needle}` missing or out of order"));
            last += at + needle.len();
        }
        // With the mode, what a dial sets is exactly the kill switch's side.
        let of = |signature: &str| {
            let rest = &source[source.find(signature).unwrap()..];
            &rest[..rest.find("\n}").unwrap()]
        };
        let exceptions = of("async fn apply_exceptions(");
        for global in [
            "killswitch::set_lan_sharing(local_network_sharing)",
            "killswitch::set_lan_resolvers(custom_dns.unwrap_or_default())",
            "wfp::set_local_network_sharing(local_network_sharing)",
            "wfp::set_split_tunnel_apps(split_tunnel_apps)",
        ] {
            assert!(exceptions.contains(global), "{global}");
        }
        let dial = of("pub(super) async fn apply_vpn_settings(");
        for needle in ["wfp::set_lockdown_mode(lockdown_mode)", "apply_exceptions("] {
            assert!(dial.contains(needle), "{needle}");
        }
    }

    /// WIN-FIX-3: the relays take WireGuard on 51820 only. "53" and custom
    /// ports, offered by earlier builds, failed the handshake on every relay;
    /// a stale value left in a settings file or a reconnect record must never
    /// be dialled, and 51820 is what "auto" dials anyway.
    #[test]
    fn only_the_relays_port_is_ever_dialled() {
        assert_eq!(dialable_wireguard_port("51820"), Some(51820));
        for stale in ["auto", "53", "443", "1194", "0", "", "abc", "65535"] {
            assert_eq!(dialable_wireguard_port(stale), None, "{stale:?}");
        }
        let endpoint_for = |setting: &str| {
            let response: ConnectResponse = serde_json::from_value(serde_json::json!({
                "success": true,
                "keyId": "k1",
                "publicKey": "cGs=",
                "assignedIp": "10.8.0.2",
                "serverPublicKey": "c3BrPQ==",
                "endpoint": "203.0.113.1:51820",
            }))
            .unwrap();
            build_vpn_config(response, "ams-1", None, 0, setting)
                .map(|(config, _)| config.endpoint.clone())
                .unwrap()
        };
        for setting in ["auto", "51820", "53", "5353", "not-a-port"] {
            assert_eq!(endpoint_for(setting), "203.0.113.1:51820", "{setting:?}");
        }
    }

    /// Spellings of the whole IPv4 space the scope check accepts.
    const WHOLE_V4: [&[&str]; 9] = [
        &["0.0.0.0/0"],
        &["0.0.0.0/00"],
        &["0.0.0.0/+0"],
        &["1.2.3.4/0"],
        &["0.0.0.0/1", "128.0.0.0/1"],
        &["1.0.0.0/1", "129.0.0.0/1"],
        &["0.0.0.0/2", "64.0.0.0/2", "128.0.0.0/2", "192.0.0.0/2"],
        &["0.0.0.0/1", "128.0.0.0/2", "192.0.0.0/2"],
        &["0.0.0.0/0", "10.0.0.0/8"],
    ];

    /// The same for both families.
    const WHOLE_V4_AND_V6: [&[&str]; 6] = [
        &["0.0.0.0/0", "::/0"],
        &["0.0.0.0/0", "::/00"],
        &["0.0.0.0/0", "0:0::0/0"],
        &["0.0.0.0/0", "2001:db8::1/0"],
        &["0.0.0.0/0", "::/1", "8000::/1"],
        &["0.0.0.0/0", "1::/1", "8001::/1"],
    ];

    fn config_with_scope(scope: &[&str], client_ipv6: Option<&str>) -> Result<VpnConfig, String> {
        let mut response = serde_json::json!({
            "success": true,
            "keyId": "k1",
            "publicKey": "cGs=",
            "assignedIp": "10.8.0.2",
            "serverPublicKey": "c3BrPQ==",
            "endpoint": "203.0.113.1:51820",
            "allowedIps": scope,
        });
        if let Some(address) = client_ipv6 {
            response["clientIpv6"] = address.into();
        }
        let response: ConnectResponse = serde_json::from_value(response).unwrap();
        build_vpn_config(response, "ams-1", None, 0, "auto").map(|(config, _)| config)
    }

    /// The tunnel scope reaches the platform tunnels in one spelling, however
    /// the server wrote it, and only after the check: a scope that is not the
    /// whole address space is still refused.
    #[test]
    fn the_config_carries_the_tunnel_scope_in_one_spelling() {
        for scope in WHOLE_V4 {
            let config = config_with_scope(scope, None).unwrap();
            assert_eq!(config.allowed_ips, ["0.0.0.0/0"], "{scope:?}");
            assert!(config.allowed_ips_v6.is_empty(), "{scope:?}");
        }
        for scope in WHOLE_V4_AND_V6 {
            let config = config_with_scope(scope, Some("fd00::2/128")).unwrap();
            assert_eq!(config.allowed_ips, ["0.0.0.0/0"], "{scope:?}");
            assert_eq!(config.allowed_ips_v6, ["::/0"], "{scope:?}");

            // Without a tunnel IPv6 address there is nothing to route.
            let config = config_with_scope(scope, None).unwrap();
            assert_eq!(config.allowed_ips, ["0.0.0.0/0"], "{scope:?}");
            assert!(config.allowed_ips_v6.is_empty(), "{scope:?}");
        }

        for scope in [&["10.0.0.0/8"][..], &["0.0.0.0/1"], &["0.0.0.0/0/0"]] {
            assert!(config_with_scope(scope, None).is_err(), "{scope:?}");
        }
        let half_v6 = config_with_scope(&["0.0.0.0/0", "::/1"], Some("fd00::2/128"));
        assert!(half_v6.is_err(), "{half_v6:?}");
    }

    /// What Windows adds for each of these spellings: the two halves, each of
    /// them mandatory, and nothing else.
    #[test]
    fn every_accepted_scope_gives_windows_both_halves() {
        use crate::vpn::win_routes;
        let half = |network: &str| (network.to_string(), "128.0.0.0".to_string());

        let ipv4_only = WHOLE_V4.into_iter().map(|scope| (scope, None));
        let dual_stack = WHOLE_V4_AND_V6
            .into_iter()
            .map(|scope| (scope, Some("fd00::2/128")));
        for (scope, client_ipv6) in ipv4_only.chain(dual_stack) {
            let config = config_with_scope(scope, client_ipv6).unwrap();
            let routes = win_routes::v4(&config.allowed_ips).unwrap();
            assert_eq!(routes, [half("0.0.0.0"), half("128.0.0.0")], "{scope:?}");
            assert!(
                routes
                    .iter()
                    .all(|(network, mask)| win_routes::is_half_v4(network, mask)),
                "{scope:?}"
            );
            if client_ipv6.is_some() {
                let routes: Vec<String> = win_routes::v6(&config.allowed_ips_v6)
                    .unwrap()
                    .iter()
                    .map(|(network, prefix)| format!("{network}/{prefix}"))
                    .collect();
                assert_eq!(routes, ["::/1", "8000::/1"], "{scope:?}");
            }
        }
    }

    /// AUD-DESK-08: a relay the kill switch could not permit, a host name or
    /// an IPv6 literal, is refused here, the Stealth relay too when Stealth is
    /// used. Before, it was built, and the permit stayed on the previous
    /// relay (`session::apply_relay_permit`).
    #[test]
    fn a_relay_endpoint_that_is_not_an_ipv4_address_is_refused() {
        let build = |endpoint: &str, stealth: Option<(bool, &str)>| {
            let mut response = serde_json::json!({
                "success": true,
                "keyId": "k1",
                "publicKey": "cGs=",
                "assignedIp": "10.8.0.2",
                "serverPublicKey": "c3BrPQ==",
                "endpoint": endpoint,
            });
            if let Some((enabled, xray)) = stealth {
                response["stealthEnabled"] = enabled.into();
                response["xrayEndpoint"] = xray.into();
            }
            let response: ConnectResponse = serde_json::from_value(response).unwrap();
            build_vpn_config(response, "ams-1", None, 0, "auto")
                .map(|(config, _)| config.endpoint.clone())
        };
        for endpoint in ["relay.example.net:51820", "[2001:db8::1]:51820"] {
            let refused = build(endpoint, None);
            assert!(
                refused
                    .as_ref()
                    .is_err_and(|e| e.contains("not an IPv4 address")),
                "{endpoint}: {refused:?}"
            );
        }
        let stealth = build("203.0.113.1:51820", Some((true, "relay.example.net:8443")));
        assert!(stealth.is_err(), "{stealth:?}");

        // The controls: addresses, and a Stealth relay that is not used.
        assert_eq!(
            build("203.0.113.1:51820", None).unwrap(),
            "203.0.113.1:51820"
        );
        for stealth in [
            (true, "203.0.113.1:8443"),
            (false, "relay.example.net:8443"),
        ] {
            assert!(
                build("203.0.113.1:51820", Some(stealth)).is_ok(),
                "{stealth:?}"
            );
        }
    }

    /// A Stealth response as the API sends it, with the two endpoints given.
    fn stealth_response(stealth: &str, wireguard: Option<&str>) -> ConnectResponse {
        let mut response = serde_json::json!({
            "success": true,
            "stealthEnabled": true,
            "xrayEndpoint": stealth,
            "xrayUuid": "123e4567-e89b-12d3-a456-426614174000",
            "xrayPublicKey": "A".repeat(43),
            "xrayShortId": "abcdef01",
            "xraySni": "www.example.com",
        });
        if let Some(wireguard) = wireguard {
            response["endpoint"] = wireguard.into();
        }
        serde_json::from_value(response).unwrap()
    }

    /// `stealth_config`, and what it logged.
    fn stealth_config_logged(
        response: &ConnectResponse,
        custom_port: &str,
    ) -> (Result<crate::vpn::xray::XrayConfig, IpcError>, String) {
        use std::io::{Read, Seek};
        let mut log = tempfile::tempfile().unwrap();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(std::sync::Mutex::new(log.try_clone().unwrap()))
            .finish();
        let config =
            tracing::subscriber::with_default(subscriber, || stealth_config(response, custom_port));
        let mut text = String::new();
        log.rewind().unwrap();
        log.read_to_string(&mut text).unwrap();
        (config, text)
    }

    /// MR-826: with two different servers, xray connects to the Stealth one
    /// and asks it for the WireGuard one, and the kill switch permits the
    /// Stealth one only. Today the API sends the same address for both. (That
    /// the two reach xray's config as they should:
    /// `xray::tests::the_target_is_the_wireguard_host`.)
    #[test]
    fn stealth_connects_to_its_own_server_and_targets_the_wireguard_one() {
        let response = stealth_response("203.0.113.9:8443", Some("203.0.113.1:41820"));
        let (config, log) = stealth_config_logged(&response, "auto");
        let config = config.expect("a valid Stealth response");
        assert_eq!(config.endpoint, "203.0.113.9:8443");
        assert_eq!(config.wg_host, std::net::Ipv4Addr::new(203, 0, 113, 1));
        assert_eq!(config.wg_port, 41820);
        assert_eq!(
            crate::commands::session::stealth_relay(&response).as_deref(),
            Some("203.0.113.9:8443")
        );
        // The difference is logged once, without the addresses.
        assert_eq!(log.matches("not the Stealth server").count(), 1, "{log}");
        assert!(!log.contains("203.0.113"), "{log}");

        // One server, as today: nothing to log.
        let response = stealth_response("203.0.113.1:8443", Some("203.0.113.1:41820"));
        let (config, log) = stealth_config_logged(&response, "auto");
        let config = config.expect("a valid Stealth response");
        assert_eq!(config.wg_host, std::net::Ipv4Addr::new(203, 0, 113, 1));
        assert_eq!(config.wg_port, 41820);
        assert!(!log.contains("not the Stealth server"), "{log}");
    }

    /// MR-826: without a WireGuard address and port that can be read, Stealth
    /// does not start. No port is guessed.
    #[test]
    fn stealth_does_not_start_without_a_readable_wireguard_endpoint() {
        for endpoint in [
            None,
            Some("203.0.113.1"),
            Some("203.0.113.1:"),
            Some("203.0.113.1:0"),
            Some("203.0.113.1:65536"),
            Some("203.0.113.1:port"),
            Some(":41820"),
            Some("relay.example.net:41820"),
            Some("[2001:db8::1]:41820"),
        ] {
            let response = stealth_response("203.0.113.1:8443", endpoint);
            let error = stealth_config(&response, "auto").expect_err("no target to give xray");
            assert_eq!(error.code, IpcErrorCode::StealthFailed, "{endpoint:?}");
        }
        // A saved "51820" is the user's own word for the port, not a guess.
        let response = stealth_response("203.0.113.1:8443", Some("203.0.113.1"));
        assert_eq!(stealth_config(&response, "51820").unwrap().wg_port, 51820);
    }

    /// WIN-FIX-3 P0: `get_vpn_status` answers while every lock the engine has
    /// is held (a connect stuck in a synchronous step, a teardown stopping the
    /// tunnel) and while the stealth helper's slot is busy. In T5 the status
    /// queued behind a stalled tunnel and the UI went dead with it.
    #[tokio::test]
    async fn the_status_answers_while_the_engine_is_wedged() {
        fn not_blocking() -> crate::vpn::manager::BlockProbe {
            crate::vpn::manager::BlockProbe {
                blocking: false,
                holds_block_while_connected: false,
                permits_tunnel: false,
                held_over: false,
            }
        }
        let vm = VpnManager::with_block_probe(not_blocking);
        let xray = XrayManager::new();
        let _engine = vm.wedge_for_test().await;
        let _transport = xray.hold_slot_for_test().await;
        let status = tokio::time::timeout(
            std::time::Duration::from_millis(500),
            build_vpn_status(&vm, &xray),
        )
        .await
        .expect("the status waited on the engine");
        assert_eq!(status.state, "disconnected");
        assert!(!status.stealth_active);
    }

    /// The Stealth sign is about this session. After a connect that goes
    /// direct, the helper of the session before runs a moment longer: no sign.
    /// The child only waits; nothing leaves the machine.
    #[tokio::test]
    async fn a_helper_that_still_runs_does_not_make_a_direct_session_stealth() {
        let mut waits = if cfg!(target_os = "windows") {
            let mut waits = std::process::Command::new("cmd.exe");
            waits.args(["/c", "ping -n 30 127.0.0.1 >nul"]);
            waits
        } else {
            let mut waits = std::process::Command::new("sleep");
            waits.arg("30");
            waits
        };
        let child = waits
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn a long-running child");
        let vm = VpnManager::new();
        let xray = XrayManager::new();
        xray.adopt_for_test(child).await;

        vm.connected_for_test(false, true).await;
        let direct = build_vpn_status(&vm, &xray).await;
        assert!(direct.stealth_not_in_plan && !direct.stealth_active);

        vm.connected_for_test(true, false).await;
        let stealth = build_vpn_status(&vm, &xray).await;
        assert!(stealth.stealth_active && !stealth.stealth_not_in_plan);

        xray.stop().await;
        let ended = build_vpn_status(&vm, &xray).await;
        assert!(!ended.stealth_active, "the helper has ended");
    }

    /// The status carries the kill switch mode the session has, which the
    /// screen compares with the saved switch, and a change of it alone is
    /// published.
    #[tokio::test]
    async fn the_status_carries_the_mode_the_session_has() {
        use std::sync::atomic::{AtomicBool, Ordering};
        static HOLDS: AtomicBool = AtomicBool::new(true);
        fn probe() -> crate::vpn::manager::BlockProbe {
            crate::vpn::manager::BlockProbe {
                blocking: false,
                holds_block_while_connected: HOLDS.load(Ordering::SeqCst),
                permits_tunnel: false,
                held_over: false,
            }
        }
        let vm = VpnManager::with_block_probe(probe);
        let xray = XrayManager::new();
        vm.refresh_status();
        let status = build_vpn_status(&vm, &xray).await;
        assert!(status.kill_switch_always_on && !status.kill_switch_blocking);

        HOLDS.store(false, Ordering::SeqCst);
        vm.refresh_status();
        let after = build_vpn_status(&vm, &xray).await;
        assert!(!after.kill_switch_always_on);
        assert_eq!(after.seq, status.seq + 1);
    }

    // ------------------------------------------------------------------
    // PR #160 review, must-fix 1: BirdoShield vs Custom DNS. `build_vpn_config`
    // writes Custom DNS into the tunnel ahead of the server's resolver, so the
    // connect body must not request a filtering resolver the tunnel will not
    // use — and the UI gate in VpnSettings.tsx applies the same rule.
    // ------------------------------------------------------------------

    #[test]
    fn dns_filtering_is_dropped_when_custom_dns_is_set() {
        let custom = vec!["9.9.9.9".to_string(), "149.112.112.112".to_string()];
        assert!(!effective_dns_filtering(true, Some(&custom)));
        // A single custom resolver is enough — same threshold as the tunnel builder.
        let one = vec!["1.1.1.1".to_string()];
        assert!(!effective_dns_filtering(true, Some(&one)));
    }

    /// Owner 2026-11-13: the connect flag needs the fleet gate known to be on,
    /// whatever the preference says.
    #[test]
    fn dns_filtering_is_sent_only_while_the_fleet_gate_is_on() {
        use crate::api::client::dns_filtering_with_gate as gated;
        assert!(gated(true, true));
        assert!(!gated(true, false));
        assert!(!gated(false, true));
        assert!(!gated(false, false));
    }

    /// A successful fetch sets the process-wide gate to
    /// `dnsFilteringAvailable == Some(true)`: an explicit `false` and an absent
    /// field both turn it off. The ONLY test that writes the process-wide gate
    /// (nothing else in the suite reads it), so it cannot race another test.
    ///
    /// MR-2373: the gate starts at what the last run left on record (here ON,
    /// as `commands::shield_gate::load` restores it before the window can
    /// dial), so a cold-start dial sends the flag before the first fetch; and
    /// every CHANGE a fetch makes, and only a change, is kept for the next
    /// launch. At 6ddfdc8 it started off, in memory only.
    #[test]
    fn the_fleet_gate_is_on_only_for_an_explicit_true() {
        use crate::api::client::{
            dns_filtering_gate_on, dns_filtering_with_gate, note_dns_filtering_gate,
            restore_dns_filtering_gate,
        };
        use std::sync::atomic::{AtomicUsize, Ordering};
        static KEPT: AtomicUsize = AtomicUsize::new(0);
        restore_dns_filtering_gate(true, || {
            KEPT.fetch_add(1, Ordering::SeqCst);
        });
        assert!(dns_filtering_gate_on(), "the last run's ON");
        assert!(
            dns_filtering_with_gate(true, dns_filtering_gate_on()),
            "a cold-start dial sends the flag"
        );
        assert_eq!(KEPT.load(Ordering::SeqCst), 0, "restoring is no change");
        note_dns_filtering_gate(Some(true));
        assert!(dns_filtering_gate_on());
        assert_eq!(
            KEPT.load(Ordering::SeqCst),
            0,
            "an unchanged answer is not rewritten"
        );
        note_dns_filtering_gate(None);
        assert!(!dns_filtering_gate_on(), "absent is not on");
        assert_eq!(KEPT.load(Ordering::SeqCst), 1, "the change is kept");
        note_dns_filtering_gate(Some(true));
        note_dns_filtering_gate(Some(false));
        assert!(!dns_filtering_gate_on());
        assert_eq!(KEPT.load(Ordering::SeqCst), 3);
        note_dns_filtering_gate(None);
        assert!(!dns_filtering_gate_on());
        assert_eq!(KEPT.load(Ordering::SeqCst), 3);
    }

    /// MR-2373 (the reviewer's "no test pins the wiring"): the gate is moved
    /// by a SUCCESSFUL config fetch and by nothing else: `get_client_config`
    /// notes the answer only after the response was read as the config (a
    /// failed fetch returns before it), and nothing else in the client
    /// writes the gate but `note_dns_filtering_gate` and the start-up
    /// restore.
    #[test]
    fn only_a_successful_config_fetch_moves_the_fleet_gate() {
        let client = include_str!("../api/client.rs").replace('\r', "");
        let code = &client[..client
            .find("mod control_plane_hosts_tests")
            .expect("the tests")];
        let fetch = &code[code
            .find("pub async fn get_client_config(&self)")
            .expect("get_client_config")..];
        let fetch = &fetch[..fetch.find("\n    }").expect("end of fn")];
        let read = fetch
            .find(".await?;")
            .expect("the config read, failing first");
        let noted = fetch
            .find("note_dns_filtering_gate(config.dns_filtering_available);")
            .expect("the gate noted");
        assert!(read < noted, "noted before the fetch succeeded");
        assert_eq!(
            code.matches("DNS_FILTERING_GATE_ON.store(").count()
                + code.matches("DNS_FILTERING_GATE_ON.swap(").count(),
            2,
            "another writer of the gate"
        );
        assert_eq!(
            code.matches("note_dns_filtering_gate(").count(),
            2,
            "its definition and the one call"
        );
    }

    /// The gate is applied at the wire, not folded into the settings the
    /// session records: `apply_vpn_settings` keeps the preference.
    #[test]
    fn apply_vpn_settings_keeps_the_preference_and_leaves_the_gate_to_the_wire() {
        let source = include_str!("vpn.rs").replace('\r', "");
        let body = &source[source
            .find("pub(super) async fn apply_vpn_settings(")
            .expect("apply_vpn_settings")..];
        let body = &body[..body.find("\n}").expect("end of apply_vpn_settings")];
        assert!(body.contains(
            "let dns_filtering = effective_dns_filtering(dns_filtering, custom_dns.as_deref());"
        ));
        assert!(!body.contains("dns_filtering_gate_on("));
    }

    #[test]
    fn dns_filtering_survives_no_or_empty_custom_dns() {
        assert!(effective_dns_filtering(true, None));
        // An empty list is what `build_vpn_config` treats as "no custom DNS"
        // (`filter(|d| !d.is_empty())`), so it must not gate the flag either.
        let empty: Vec<String> = Vec::new();
        assert!(effective_dns_filtering(true, Some(&empty)));
    }

    #[test]
    fn dns_filtering_off_stays_off_regardless_of_custom_dns() {
        let custom = vec!["9.9.9.9".to_string()];
        assert!(!effective_dns_filtering(false, None));
        assert!(!effective_dns_filtering(false, Some(&custom)));
    }

    /// The tunnel-builder side of the same rule, asserted directly: with Custom
    /// DNS set, the resolver the server returned (the filtering one under
    /// BirdoShield) is NOT what lands in the tunnel. This is the precedence
    /// `effective_dns_filtering` exists to keep the connect body honest about.
    #[test]
    fn build_vpn_config_prefers_custom_dns_over_server_resolver() {
        // Built from the wire shape (camelCase) so the test goes through the
        // same serde defaults a real /vpn/connect response does.
        let response: ConnectResponse = serde_json::from_value(serde_json::json!({
            "success": true,
            "keyId": "key-1",
            "publicKey": "pub",
            "assignedIp": "10.0.0.2/32",
            "serverPublicKey": "spk",
            "endpoint": "203.0.113.1:51820",
            "dns": ["10.64.0.1"],            // the filtering resolver
            "allowedIps": ["0.0.0.0/0"],
        }))
        .unwrap();
        let (config, _) = build_vpn_config(
            response,
            "server-1",
            Some(vec!["9.9.9.9".into()]),
            0,
            "auto",
        )
        .expect("config builds");
        assert_eq!(config.dns, vec!["9.9.9.9".to_string()]);
    }

    /// The exact shape a DPI-filtered connect produces: wireguard_new's marker,
    /// wrapped by handshake_with_retry, tunnel start, and VpnManager::connect.
    /// The marker is read ONCE, at the tunnel stage (`from_tunnel_failure`),
    /// and the fallback keys on the typed outcome.
    #[test]
    fn classifies_wrapped_handshake_timeout_as_fallback() {
        let err = IpcError::from_tunnel_failure(&format!(
            "Failed to start tunnel: Handshake failed after 3 attempts: {}",
            crate::vpn::ERR_HANDSHAKE_NO_RESPONSE
        ));
        assert_eq!(
            transport_fallback_reason(&err),
            Some(FALLBACK_HANDSHAKE_TIMEOUT)
        );
    }

    #[test]
    fn classifies_refused_transport_as_fallback() {
        let err = IpcError::from_tunnel_failure(&format!(
            "Failed to start tunnel: Handshake failed after 3 attempts: {}: \
             An existing connection was forcibly closed by the remote host. (os error 10054)",
            crate::vpn::ERR_HANDSHAKE_RECV
        ));
        assert_eq!(
            transport_fallback_reason(&err),
            Some(FALLBACK_TRANSPORT_BLOCKED)
        );
    }

    /// A firewall on this computer that forbids the direct path is a case
    /// Stealth Mode can get around.
    #[test]
    fn classifies_a_handshake_this_computer_refused_as_fallback() {
        let err = IpcError::from_tunnel_failure(&format!(
            "Failed to start tunnel: Handshake failed after 3 attempts: {}: \
             Failed to send handshake: (os error 10013)",
            crate::vpn::ERR_HANDSHAKE_BLOCKED
        ));
        assert_eq!(
            transport_fallback_reason(&err),
            Some(FALLBACK_TRANSPORT_BLOCKED)
        );
    }

    /// Every other failure must NOT trigger a fallback — a stealth rebuild
    /// would mask the real error (auth, config, elevation, server refusal).
    /// A code alone, whatever its words, never carries a transport outcome.
    #[test]
    fn non_transport_errors_do_not_classify() {
        for err in [
            IpcError::new(
                IpcErrorCode::SessionExpired,
                "Not authenticated. Please log in first.",
            ),
            IpcError::new(IpcErrorCode::ServerError, "Missing key_id in response"),
            IpcError::from_tunnel_failure("Connection timed out after 30s"),
            IpcError::new(
                IpcErrorCode::StealthFailed,
                "Stealth mode was requested but the server did not enable it.",
            ),
            IpcError::new(IpcErrorCode::Unknown, crate::vpn::ERR_HANDSHAKE_NO_RESPONSE),
        ] {
            assert_eq!(transport_fallback_reason(&err), None, "{err}");
        }
    }

    /// W1-031 (C-24): a response that still carries a server-generated private
    /// key cannot put it in the tunnel. The field no longer exists on the
    /// response type, the config has no key field at all (MR-822), and the
    /// only key a tunnel takes is a `WgPrivateKey`, which nothing can
    /// deserialize (asserted at compile time beside it).
    #[test]
    fn connect_response_private_key_is_never_used() {
        // Zero entropy on purpose, so no secret scanner reads it as a real key.
        let server_sent_key = "k".repeat(44);
        let response: ConnectResponse = serde_json::from_value(serde_json::json!({
            "success": true,
            "keyId": "key-1",
            "privateKey": server_sent_key,
            "publicKey": "pub",
            "assignedIp": "10.0.0.2",
            "serverPublicKey": "spk",
            "endpoint": "203.0.113.1:51820",
            "dns": ["10.64.0.1"],
            "allowedIps": ["0.0.0.0/0"],
        }))
        .unwrap();
        let (config, _) = build_vpn_config(response, "server-1", None, 0, "auto").unwrap();
        assert!(!format!("{config:?}").contains(&server_sent_key));
    }

    /// Contract §1: the exact key set of `VpnStatus`, camelCase throughout
    /// (the casing correction of 2026-09-30); the IpcError inside keeps its
    /// contract shape.
    #[test]
    fn vpn_status_serializes_the_contract_shape() {
        let status = VpnStatus {
            state: "reconnecting",
            phase: Some(ConnectPhase::Handshaking),
            reconnect_attempt: Some(2),
            reconnect_max: Some(10),
            kill_switch_blocking: true,
            kill_switch_ending: false,
            kill_switch_lifted: false,
            kill_switch_always_on: true,
            kill_switch_held_over: false,
            error: Some(IpcError::new(IpcErrorCode::ServerUnreachable, "x")),
            server_id: Some("exit-1".into()),
            server_origin: Some(SelectionOrigin::User.as_str()),
            multi_hop: Some(MultiHopStatus {
                entry_id: "entry-1".into(),
                entry_name: "Frankfurt".into(),
                exit_id: "exit-1".into(),
                exit_name: "Reykjavik".into(),
            }),
            gave_up: Some(GaveUp { attempts: 10 }),
            seq: 7,
            bytes_sent: 1,
            bytes_received: 2,
            connected_at: None,
            server_name: Some("Frankfurt → Reykjavik".into()),
            stealth_active: false,
            stealth_not_in_plan: true,
            quantum_active: false,
            pq_mode: crate::vpn::birdo_pq::PqMode::Disabled,
            dns_degraded: vec![],
            names_elsewhere: true,
        };
        let json = serde_json::to_value(&status).unwrap();
        let mut keys: Vec<&str> = json
            .as_object()
            .unwrap()
            .keys()
            .map(|k| k.as_str())
            .collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "bytesReceived",
                "bytesSent",
                "connectedAt",
                "dnsDegraded",
                "error",
                "gaveUp",
                "killSwitchAlwaysOn",
                "killSwitchBlocking",
                "killSwitchEnding",
                "killSwitchHeldOver",
                "killSwitchLifted",
                "multiHop",
                "namesElsewhere",
                "phase",
                "pqMode",
                "quantumActive",
                "reconnectAttempt",
                "reconnectMax",
                "seq",
                "serverId",
                "serverName",
                "serverOrigin",
                "state",
                "stealthActive",
                "stealthNotInPlan"
            ]
        );
        assert_eq!(json["phase"], "handshaking");
        assert_eq!(json["serverOrigin"], "user", "MR-2569");
        assert_eq!(json["namesElsewhere"], true);
        assert_eq!(json["stealthNotInPlan"], true);
        assert_eq!(json["gaveUp"], serde_json::json!({ "attempts": 10 }));
        assert_eq!(json["error"]["code"], "server_unreachable");
        assert!(json["error"].get("retry_after_secs").is_some());
        assert_eq!(
            json["multiHop"],
            serde_json::json!({
                "entryId": "entry-1",
                "entryName": "Frankfurt",
                "exitId": "exit-1",
                "exitName": "Reykjavik"
            })
        );
    }

    /// No silent downgrade, with the right code for each refusal.
    #[test]
    fn protection_refusals_carry_their_codes() {
        let mut resp = withheld_psk_response(Some(false));
        resp.stealth_enabled = Some(false);
        assert_eq!(
            enforce_requested_protection(&resp, true, false)
                .unwrap_err()
                .code,
            IpcErrorCode::StealthFailed
        );
        assert_eq!(
            enforce_requested_protection(&resp, false, true)
                .unwrap_err()
                .code,
            IpcErrorCode::PqFailed
        );
        assert!(enforce_requested_protection(&resp, false, false).is_ok());
    }

    /// The answer to a connect, with `fields` in it, as the single-hop and the
    /// Multi-Hop door read it from the wire.
    fn answers(fields: serde_json::Value) -> [ConnectResponse; 2] {
        let mut wire = serde_json::json!({ "success": true, "quantumEnabled": false });
        wire.as_object_mut()
            .unwrap()
            .extend(fields.as_object().unwrap().clone());
        let single: ConnectResponse = serde_json::from_value(wire.clone()).unwrap();
        let multi: crate::api::types::MultiHopConnectResponse =
            serde_json::from_value(wire).unwrap();
        [single, multi.into()]
    }

    /// The saved Stealth Mode switch outlives the plan it was turned on with.
    /// The server then answers with a tunnel that has none and says why, and
    /// the connect goes on: refused, that user could not connect at all.
    #[test]
    fn a_plan_without_stealth_mode_connects_without_it() {
        for answer in answers(serde_json::json!({
            "stealthEnabled": false,
            "stealthUnavailableReason": "entitlement",
        })) {
            assert_eq!(enforce_requested_protection(&answer, true, false), Ok(()));
            assert!(stealth_not_in_plan(&answer, true));
            // Nobody asked for it: nothing is missing, and nothing is said.
            assert_eq!(enforce_requested_protection(&answer, false, false), Ok(()));
            assert!(!stealth_not_in_plan(&answer, false));
            // It excuses Stealth Mode and nothing else.
            assert_eq!(
                enforce_requested_protection(&answer, true, true)
                    .unwrap_err()
                    .code,
                IpcErrorCode::PqFailed
            );
        }
    }

    /// Any other answer without Stealth Mode to run is refused, as it always
    /// was: this app never goes on without it for a reason it cannot name to
    /// the user. A grant with no endpoint is one of them: nothing would start.
    #[test]
    fn every_other_answer_without_stealth_mode_is_refused() {
        for fields in [
            serde_json::json!({}),
            serde_json::json!({ "stealthEnabled": null }),
            serde_json::json!({ "stealthEnabled": false }),
            serde_json::json!({ "stealthEnabled": false, "stealthUnavailableReason": null }),
            serde_json::json!({ "stealthEnabled": false, "stealthUnavailableReason": "" }),
            serde_json::json!({
                "stealthEnabled": false, "stealthUnavailableReason": "unconfigured"
            }),
            serde_json::json!({ "stealthEnabled": false, "stealthUnavailableReason": "plan" }),
            serde_json::json!({
                "stealthEnabled": false, "stealthUnavailableReason": "Entitlement"
            }),
            serde_json::json!({
                "stealthEnabled": false, "stealthUnavailableReason": " entitlement"
            }),
            serde_json::json!({ "stealthEnabled": false, "stealthUnavailableReason": 1 }),
            serde_json::json!({ "stealthEnabled": false, "stealthUnavailableReason": true }),
            serde_json::json!({
                "stealthEnabled": false, "stealthUnavailableReason": ["entitlement"]
            }),
            // The reason without the answer it belongs to.
            serde_json::json!({ "stealthUnavailableReason": "entitlement" }),
            // Granted, and nowhere to run it to.
            serde_json::json!({ "stealthEnabled": true }),
            // Somewhere to run it to, and no word that it was granted.
            serde_json::json!({ "xrayEndpoint": "203.0.113.7:443" }),
            serde_json::json!({ "stealthEnabled": null, "xrayEndpoint": "203.0.113.7:443" }),
            serde_json::json!({
                "stealthEnabled": true, "stealthUnavailableReason": "entitlement"
            }),
        ] {
            for answer in answers(fields.clone()) {
                assert!(!stealth_not_in_plan(&answer, true), "{fields}");
                let refused = enforce_requested_protection(&answer, true, false);
                assert_eq!(
                    refused.map_err(|e| e.code),
                    Err(IpcErrorCode::StealthFailed),
                    "{fields}"
                );
                // Without the wish there is nothing to hold it to.
                assert_eq!(enforce_requested_protection(&answer, false, false), Ok(()));
            }
        }
    }

    /// Granted with an endpoint: as asked, whatever stands beside it.
    #[test]
    fn a_granted_stealth_mode_is_not_missing_from_the_plan() {
        for answer in answers(serde_json::json!({
            "stealthEnabled": true,
            "xrayEndpoint": "203.0.113.7:443",
            "stealthUnavailableReason": "entitlement",
        })) {
            assert_eq!(enforce_requested_protection(&answer, true, false), Ok(()));
            assert!(!stealth_not_in_plan(&answer, true));
        }
    }

    // ------------------------------------------------------------------
    // OPEN-WORK G5: with `pqClientCanDecapsulate:true` on the wire the backend
    // withholds `presharedKey`. This proves that a withheld PSK can never
    // degrade to a classical/no-PSK tunnel: when quantum mode is on and the
    // ciphertext cannot be decapsulated, derive_quantum_psk must ERR, not
    // return the (absent) server PSK or Ok(None).
    // ------------------------------------------------------------------

    /// Synthetic backend response: quantum on, PSK withheld, undecapsulatable
    /// ciphertext ("AAAA" is 3 bytes, ML-KEM-1024 ciphertexts are 1568).
    fn withheld_psk_response(quantum_enabled: Option<bool>) -> ConnectResponse {
        ConnectResponse {
            success: true,
            message: None,
            quota_exceeded: false,
            refusal_reason: None,
            rebuild_refused: None,
            account_restriction: None,
            device_notice: None,
            key_id: Some("k1".into()),
            public_key: None,
            preshared_key: None,
            assigned_ip: None,
            client_ipv6: None,
            server_public_key: None,
            endpoint: None,
            dns: None,
            allowed_ips: None,
            mtu: None,
            persistent_keepalive: None,
            server_node: None,
            stealth_enabled: None,
            stealth_unavailable_reason: None,
            xray_endpoint: None,
            xray_uuid: None,
            xray_public_key: None,
            xray_short_id: None,
            xray_sni: None,
            xray_flow: None,
            quantum_enabled,
            rosenpass_public_key: Some("AAAA".into()),
            rosenpass_endpoint: Some("bm9uY2U=".into()),
            pq_key_confirm_tag: crate::api::types::ConfirmTagField::Absent,
        }
    }

    #[test]
    fn derive_quantum_psk_fails_closed_when_psk_withheld() {
        let resp = withheld_psk_response(Some(true));
        let r = derive_quantum_psk(&resp, Some(crate::vpn::birdo_pq::PqSession::begin()));
        assert!(r.is_err(), "expected fail-closed Err, got {r:?}");
        let err = r.unwrap_err();
        assert_eq!(err.code, IpcErrorCode::PqFailed);
        assert!(err.message.contains("silent downgrade"));
    }

    /// Control: the same response with quantum OFF is the legacy no-PSK path
    /// and must NOT abort — proves the test above bites on `quantum_enabled`
    /// specifically, not on the missing PSK alone.
    #[test]
    fn derive_quantum_psk_allows_no_psk_when_quantum_off() {
        let resp = withheld_psk_response(Some(false));
        assert_eq!(derive_quantum_psk(&resp, None), Ok(None));
    }

    /// MR-703: quantum on, but this connect made no keypair (a bug upstream,
    /// never a user state). It aborts, and does so even though the server
    /// offers a classical PSK: no session, no decapsulation, no demotion.
    #[test]
    fn quantum_on_without_a_session_aborts() {
        let mut resp = withheld_psk_response(Some(true));
        resp.preshared_key = Some("c2VydmVyLXN1cHBsaWVkLWNsYXNzaWNhbC1wc2s=".into());
        let r = derive_quantum_psk(&resp, None);
        assert!(r.is_err(), "expected fail-closed Err, got {r:?}");
        let err = r.unwrap_err();
        assert_eq!(err.code, IpcErrorCode::PqFailed);
        assert!(err.message.contains("silent downgrade"));
    }

    /// The consequence of a BirdoPQ decapsulation that cannot happen — an
    /// malformed ciphertext, a missing nonce, a connect with no keypair — is
    /// an ABORTED connect, never a demotion to the server's
    /// classical PSK. Three comments in `vpn::birdo_pq` once justified
    /// discarding the user's long-lived ML-KEM identity key with the opposite
    /// claim: a permanent, silent demotion for the life of the install. It
    /// cannot occur, and this is the assertion that would have said so. (The
    /// exact phrase is not repeated here — scripts/ci/check-pq-features.sh
    /// bans it from `src/` outright.) Here the server DOES offer a classical
    /// `preshared_key`, so `Ok(Some(_))` is sitting there for the taking and
    /// is still refused.
    #[test]
    fn undecapsulatable_pq_aborts_even_when_a_server_psk_is_offered() {
        let mut resp = withheld_psk_response(Some(true));
        resp.preshared_key = Some("c2VydmVyLXN1cHBsaWVkLWNsYXNzaWNhbC1wc2s=".into());
        let r = derive_quantum_psk(&resp, Some(crate::vpn::birdo_pq::PqSession::begin()));
        assert!(
            r.is_err(),
            "a failed PQ decapsulation must abort, not take the offered classical PSK; got {r:?}"
        );
        let err = r.unwrap_err();
        assert_eq!(err.code, IpcErrorCode::PqFailed);
        assert!(err.message.contains("silent downgrade"));
    }

    /// The other direction of the same correction: with `quantum_enabled` off,
    /// `try_decapsulate` returns at its first line and no keypair is touched,
    /// so nothing about the PQ engine can affect the classical path at all.
    /// The server PSK is taken. (The `PqMode` latch is process-global
    /// and other tests move it, so asserting on it here would race.)
    #[test]
    fn quantum_off_takes_the_server_psk_regardless_of_the_pq_engine() {
        let mut resp = withheld_psk_response(Some(false));
        resp.preshared_key = Some("c2VydmVyLXN1cHBsaWVkLWNsYXNzaWNhbC1wc2s=".into());
        assert_eq!(
            derive_quantum_psk(&resp, None),
            Ok(Some(Zeroizing::new(
                "c2VydmVyLXN1cHBsaWVkLWNsYXNzaWNhbC1wc2s=".to_string()
            )))
        );
    }

    // ------------------------------------------------------------------
    // OPEN-WORK K10: quick-connect picks the least-loaded ACCESSIBLE node.
    // ------------------------------------------------------------------

    fn server(id: &str, online: bool, accessible: bool, load: u8) -> crate::api::types::VpnServer {
        // Built from the wire shape so the test exercises the same serde
        // defaults quick-connect sees from /vpn/servers.
        serde_json::from_value(serde_json::json!({
            "id": id,
            "name": id,
            "country": "XX",
            "isOnline": online,
            "accessible": accessible,
            "load": load,
        }))
        .unwrap()
    }

    #[test]
    fn quick_connect_picks_lowest_load() {
        let picked = pick_quick_connect_server(
            vec![server("A", true, true, 60), server("B", true, true, 10)],
            None,
        )
        .unwrap();
        assert_eq!(picked.id, "B");
    }

    /// A free user's quick-connect must never target a plan-gated node, even
    /// when it is the emptiest — the backend would refuse and the user would
    /// see a failure instead of a connection.
    #[test]
    fn quick_connect_skips_inaccessible_even_when_emptier() {
        let picked = pick_quick_connect_server(
            vec![server("A", true, false, 5), server("B", true, true, 40)],
            None,
        )
        .unwrap();
        assert_eq!(picked.id, "B");
    }

    #[test]
    fn quick_connect_skips_offline_even_when_emptier() {
        let picked = pick_quick_connect_server(
            vec![server("A", false, true, 0), server("B", true, true, 40)],
            None,
        )
        .unwrap();
        assert_eq!(picked.id, "B");
    }

    #[test]
    fn quick_connect_none_when_all_offline() {
        assert!(pick_quick_connect_server(
            vec![server("A", false, true, 0), server("B", false, true, 0),],
            None
        )
        .is_none());
        assert!(pick_quick_connect_server(vec![], None).is_none());
    }

    /// The tray dials the user's own server when they can use it, even when a
    /// node is emptier — the same server the Connect button would dial.
    #[test]
    fn quick_connect_prefers_the_users_server_when_usable() {
        let picked = pick_quick_connect_server(
            vec![server("A", true, true, 5), server("B", true, true, 90)],
            Some("B"),
        )
        .unwrap();
        assert_eq!(picked.id, "B");
        // MR-2390: the user's own server is the user's pick, so it never
        // moves abroad when it leaves the pool. With no server of their own,
        // the best-server rule's pick is the client's.
        assert_eq!(
            quick_connect_origin(Some("B"), &picked.id),
            SelectionOrigin::User
        );
        assert_eq!(quick_connect_origin(None, "A"), SelectionOrigin::Automatic);
    }

    /// A preferred node that went offline, lost plan access or vanished falls
    /// back to the least-loaded usable one instead of failing the connect.
    #[test]
    fn quick_connect_falls_back_when_the_preferred_server_is_unusable() {
        for preferred in ["OFF", "LOCKED", "GONE"] {
            let picked = pick_quick_connect_server(
                vec![
                    server("OFF", false, true, 0),
                    server("LOCKED", true, false, 0),
                    server("A", true, true, 50),
                    server("B", true, true, 10),
                ],
                Some(preferred),
            )
            .unwrap();
            assert_eq!(picked.id, "B", "preferred {preferred}");
            // MR-2390: that fallback is the client's pick, not the user's.
            assert_eq!(
                quick_connect_origin(Some(preferred), &picked.id),
                SelectionOrigin::Automatic,
                "preferred {preferred}"
            );
        }
    }

    /// A server with a country and a city, in the `/vpn/servers` wire shape.
    fn placed(
        id: &str,
        cc: &str,
        city: &str,
        online: bool,
        load: u8,
    ) -> crate::api::types::VpnServer {
        serde_json::from_value(serde_json::json!({
            "id": id,
            "name": id,
            "country": cc,
            "countryCode": cc,
            "city": city,
            "isOnline": online,
            "accessible": true,
            "load": load,
        }))
        .unwrap()
    }

    /// The server a pick dials and who chose it, or `None` for no dial.
    fn dialled(pick: QuickPick) -> Option<(String, SelectionOrigin)> {
        match pick {
            QuickPick::Dial { server, origin } => Some((server.id, origin)),
            QuickPick::NotInCountry | QuickPick::NoServer => None,
        }
    }

    /// MR-2513: the user's server cannot be used, so the tray's Quick Connect
    /// stays in its country: the same city first, then the best server in
    /// the country, never the emptier one abroad. Still the user's pick.
    #[test]
    fn tray_quick_connect_stays_in_the_users_country() {
        let fleet = vec![
            placed("de-fra", "DE", "Frankfurt", false, 0),
            placed("de-ber", "DE", "Berlin", true, 60),
            placed("de-fra-2", "DE", "Frankfurt", true, 80),
            placed("nl-ams", "NL", "Amsterdam", true, 1),
        ];
        let user = SelectionOrigin::User;
        // Listed but offline: its own entry says where it is.
        let pick = quick_connect_pick(fleet.clone(), Some("de-fra"), Some("DE"));
        assert_eq!(dialled(pick), Some(("de-fra-2".to_string(), user)));
        // Gone from the list: the saved country is all that is left of it.
        let gone: Vec<_> = fleet.into_iter().filter(|s| s.id != "de-fra").collect();
        let pick = quick_connect_pick(gone, Some("de-fra"), Some("DE"));
        assert_eq!(dialled(pick), Some(("de-ber".to_string(), user)));
    }

    /// MR-2513: with no other server in the user's country nothing is
    /// dialled (the tray shows the window), rather than a server abroad.
    #[test]
    fn tray_quick_connect_never_leaves_the_users_country() {
        let abroad = placed("nl-ams", "NL", "Amsterdam", true, 1);
        let home = placed("de-fra", "DE", "Frankfurt", false, 0);
        let pick = quick_connect_pick(vec![home, abroad.clone()], Some("de-fra"), Some("DE"));
        assert!(matches!(pick, QuickPick::NotInCountry), "{pick:?}");
        let pick = quick_connect_pick(vec![abroad], Some("de-fra"), Some("DE"));
        assert!(matches!(pick, QuickPick::NotInCountry), "{pick:?}");
    }

    /// MR-2513: what stays as it was. The user's usable server is dialled.
    /// With no server of the user's own, or one whose country was never
    /// recorded as the user's (the client chose it), the best server
    /// anywhere is the client's pick.
    #[test]
    fn tray_quick_connect_without_a_users_country_is_unchanged() {
        let fleet = vec![
            placed("de-fra", "DE", "Frankfurt", false, 0),
            placed("de-ber", "DE", "Berlin", true, 60),
            placed("nl-ams", "NL", "Amsterdam", true, 1),
        ];
        let (user, client) = (SelectionOrigin::User, SelectionOrigin::Automatic);
        let pick = quick_connect_pick(fleet.clone(), Some("de-ber"), Some("DE"));
        assert_eq!(dialled(pick), Some(("de-ber".to_string(), user)));
        let pick = quick_connect_pick(fleet.clone(), None, None);
        assert_eq!(dialled(pick), Some(("nl-ams".to_string(), client)));
        let pick = quick_connect_pick(fleet.clone(), Some("de-fra"), None);
        assert_eq!(dialled(pick), Some(("nl-ams".to_string(), client)));
        let offline = vec![placed("de-fra", "DE", "Frankfurt", false, 0)];
        let pick = quick_connect_pick(offline, None, None);
        assert!(matches!(pick, QuickPick::NoServer), "{pick:?}");
    }

    /// REVIEW-WIN-008: the one best-server rule, run against the fixture the
    /// UI's `pickBestServer` test runs too (src/lib/ipc.test.ts). Equal loads
    /// now go by name, not list order: an idle fleet still picks
    /// deterministically, and the same node as the Connect button.
    #[test]
    fn quick_connect_follows_the_shared_best_server_fixture() {
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("fixtures/best_server.json")).unwrap();
        let cases = fixture["cases"].as_array().unwrap();
        assert!(cases.len() >= 5, "vacuity guard");
        for case in cases {
            let mut servers: Vec<crate::api::types::VpnServer> =
                serde_json::from_value(case["servers"].clone()).unwrap();
            for _order in ["as listed", "reversed"] {
                let picked = pick_quick_connect_server(servers.clone(), None).map(|s| s.id);
                assert_eq!(
                    picked.as_deref(),
                    case["expect"].as_str(),
                    "{} ({_order})",
                    case["name"]
                );
                servers.reverse();
            }
        }
    }

    // ------------------------------------------------------------------
    // MR-1943: a settings file that cannot be read connects on the defaults
    // (post-quantum ON, Windows lockdown ON), never with every protection off.
    // ------------------------------------------------------------------

    /// What `load_settings_off_runtime` answers for each way a load fails
    /// (`settings::LoadError`: unreadable, not UTF-8, unparseable, no config
    /// directory), as the string it reaches this module as.
    const LOAD_ERRORS: [&str; 4] = [
        "Failed to read settings: The process cannot access the file because it is being used by another process. (os error 32)",
        "Failed to parse settings (not UTF-8): stream did not contain valid UTF-8",
        "Failed to parse settings: expected value at line 1 column 1",
        "Failed to get config dir: unknown path",
    ];

    /// The `ReconnectInfo` of a live session with these protections.
    fn live_session(
        stealth_mode: bool,
        quantum_protection: bool,
        dns_filtering: bool,
    ) -> ReconnectInfo {
        ReconnectInfo {
            server_id: "ams-1".to_string(),
            server_name: "Amsterdam".to_string(),
            local_network_sharing: false,
            custom_mtu: 0,
            custom_port: "auto".to_string(),
            custom_dns: None,
            stealth_mode,
            quantum_protection,
            dns_filtering,
            fallback_reason: None,
            multi_hop: None,
            origin: SelectionOrigin::User,
        }
    }

    #[test]
    fn an_unreadable_settings_file_connects_on_the_defaults() {
        let defaults = AppSettings::default();
        for error in LOAD_ERRORS {
            let (settings, snapshot) = settings_in_force(Err(error.to_string()), None);
            assert_eq!(
                settings.quantum_protection, defaults.quantum_protection,
                "{error}"
            );
            assert!(
                settings.quantum_protection,
                "post-quantum stays on: {error}"
            );
            assert_eq!(settings.lockdown_mode, defaults.lockdown_mode, "{error}");
            assert_eq!(
                settings.lockdown_mode,
                cfg!(target_os = "windows"),
                "lockdown as default: {error}"
            );
            assert_eq!(settings.stealth_mode, defaults.stealth_mode, "{error}");
            assert_eq!(settings.dns_filtering, defaults.dns_filtering, "{error}");
            // The rest on the restrictive side: no custom DNS, no LAN, no
            // kill-switch exceptions.
            assert!(settings.custom_dns.is_none(), "{error}");
            assert!(!settings.local_network_sharing, "{error}");
            assert!(!settings.split_tunneling_enabled, "{error}");
            assert!(settings.split_tunnel_apps.is_empty(), "{error}");
            // Not the file's: a failed reapply must never save these back
            // over it (`restore_tunnel_settings`).
            assert!(snapshot.is_none(), "{error}");
        }
    }

    /// Upgrade-only: a switch or a reapply that meets a read error keeps the
    /// live session's stealth, post-quantum and BirdoShield, and a session
    /// that ran with one off does not take it below its default.
    #[test]
    fn an_unreadable_settings_file_keeps_the_live_sessions_protection() {
        let error = || Err(LOAD_ERRORS[0].to_string());
        let (kept, _) = settings_in_force(error(), Some(&live_session(true, true, true)));
        assert!(kept.stealth_mode, "stealth kept");
        assert!(kept.quantum_protection, "post-quantum kept");
        assert!(kept.dns_filtering, "BirdoShield kept");
        assert_eq!(kept.lockdown_mode, AppSettings::default().lockdown_mode);

        let (raised, snapshot) =
            settings_in_force(error(), Some(&live_session(false, false, false)));
        assert!(raised.quantum_protection, "never below the default");
        assert_eq!(raised.lockdown_mode, AppSettings::default().lockdown_mode);
        assert!(!raised.stealth_mode);
        assert!(!raised.dns_filtering);
        assert!(snapshot.is_none());
    }

    /// A file that was read is honoured as saved, a protection the user
    /// switched off included, and a live session never overrides it.
    #[test]
    fn a_readable_settings_file_is_honoured_as_saved() {
        let saved = AppSettings {
            quantum_protection: false,
            lockdown_mode: false,
            stealth_mode: true,
            dns_filtering: false,
            custom_dns: Some(vec!["9.9.9.9".to_string()]),
            ..AppSettings::default()
        };
        let (settings, snapshot) = settings_in_force(
            Ok((saved.clone(), true)),
            Some(&live_session(false, true, true)),
        );
        assert!(!settings.quantum_protection);
        assert!(!settings.lockdown_mode);
        assert!(settings.stealth_mode);
        assert!(!settings.dns_filtering);
        assert_eq!(settings.custom_dns, saved.custom_dns);
        let snapshot = snapshot.expect("the file's settings are the snapshot");
        assert!(!snapshot.quantum_protection && snapshot.stealth_mode);
    }

    /// AUD-DOC-18 (review of #446): the stand-in defaults of a file that
    /// cannot be verified right now are what the session runs on, but no
    /// snapshot: a reapply whose rebuild read them (the file became
    /// unverifiable after the reapply's own check) then fails the MR-1943
    /// check in `reapply_vpn_settings` instead of reporting Applied.
    #[test]
    fn an_unverifiable_files_stand_in_defaults_are_no_snapshot() {
        let (settings, snapshot) = settings_in_force(Ok((AppSettings::default(), false)), None);
        assert!(snapshot.is_none(), "stand-in defaults as the snapshot");
        assert!(settings.quantum_protection, "post-quantum stays on");
        let (_, snapshot) = settings_in_force(Ok((AppSettings::default(), true)), None);
        assert!(snapshot.is_some(), "a verified file is its own snapshot");

        // The check that a missing snapshot trips, after a rebuild that ran.
        let source = include_str!("vpn.rs");
        let reapply = &source[source.find("pub async fn reapply_vpn_settings(").unwrap()..];
        let reapply = &reapply[..reapply.find("\n}").unwrap()];
        assert!(reapply.contains("&& ar.connected_settings().await.is_none() =>"));
    }

    /// The wiring, and the log line: `apply_vpn_settings` takes every flag
    /// from [`settings_in_force`] and keeps no fallback of its own (the old
    /// ones were `false`), and the warning no longer says "disabled".
    #[test]
    fn apply_vpn_settings_takes_every_flag_from_settings_in_force() {
        let source = include_str!("vpn.rs");
        let apply = &source[source
            .find("pub(super) async fn apply_vpn_settings(")
            .unwrap()..];
        let apply = &apply[..apply.find("\n}").unwrap()];
        for needle in [
            "app.state::<AutoReconnectService>().current_info().await",
            "settings_in_force(load_session_settings_off_runtime(app).await, live.as_ref())",
            "} = settings;",
        ] {
            assert!(apply.contains(needle), "{needle}");
        }
        assert!(!apply.contains("unwrap_or"), "a fallback of its own");

        let in_force = &source[source.find("fn settings_in_force(").unwrap()..];
        let in_force = &in_force[..in_force.find("\n}").unwrap()];
        assert!(in_force.contains("tracing::warn!(\"{} ({})\", UNREADABLE_SETTINGS_FALLBACK, e)"));
        assert!(!UNREADABLE_SETTINGS_FALLBACK.contains("disabled"));
        assert!(UNREADABLE_SETTINGS_FALLBACK.contains("default settings (post-quantum on"));
    }
}
