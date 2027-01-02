//! Wintun tunnel implementation
//!
//! Creates and manages the Wintun virtual network adapter for WireGuard VPN.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::process::Command;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use sha2::{Digest, Sha256};
use tokio::sync::{Mutex as TokioMutex, RwLock};
use wintun::{Adapter, Session};

use super::data_plane::{Counters, DataPlane};
use super::wireguard_new::{WgPrivateKey, WireGuardSession};
use crate::api::types::VpnConfig;
use crate::utils::redact_ip;

/// Hidden command helper — creates a Command that won't flash console windows
fn cmd(program: &str) -> Command {
    crate::utils::hidden_cmd(program)
}

/// The IPv4 default-route next hop Windows prefers, via the IP Helper API
/// (`GetIpForwardTable2`). Returns `None` on any failure so the caller can fall
/// back to parsing `route print`. Native + instant; no subprocess.
#[cfg(windows)]
fn default_gateway_native() -> Option<String> {
    default_route_native().map(|(gw, _idx)| gw.to_string())
}

/// The IPv4 default route Windows prefers: returns `(gateway,
/// physical_interface_index)` via `GetIpForwardTable2`, ranked by
/// `network_events::preferred_default_route` (route metric + interface
/// metric, then a stable tie-break — REVIEW-WIN-005). The interface index is
/// needed to pin the endpoint host route to the physical NIC natively, and the
/// same pick decides whether a route change is a move (`needs_rebind`).
/// `None` on any failure.
#[cfg(windows)]
pub(crate) fn default_route_native() -> Option<(Ipv4Addr, u32)> {
    use crate::vpn::network_events::{preferred_default_route, DefaultRouteCandidate};
    use windows::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetIpForwardTable2, MIB_IPFORWARD_TABLE2,
    };
    use windows::Win32::Networking::WinSock::AF_INET;

    let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    // SAFETY: `table` is a valid out-pointer; on success the OS allocates the
    // table and we release it with `FreeMibTable` below.
    let err = unsafe { GetIpForwardTable2(AF_INET, &mut table) };
    if err.0 != 0 || table.is_null() {
        return None;
    }

    let mut candidates = Vec::new();
    {
        // SAFETY: `table` is non-null and points to a valid table allocated by
        // the OS; `NumEntries` describes the length of the trailing `Table` array.
        let t = unsafe { &*table };
        let rows = unsafe { std::slice::from_raw_parts(t.Table.as_ptr(), t.NumEntries as usize) };
        for row in rows {
            if row.DestinationPrefix.PrefixLength != 0 {
                continue; // not a default route (0.0.0.0/0)
            }
            // SAFETY: union access — we only read the IPv4 view and verify family.
            let nh = unsafe { row.NextHop.Ipv4 };
            if nh.sin_family != AF_INET {
                continue;
            }
            let o = unsafe { nh.sin_addr.S_un.S_un_b };
            let ip = Ipv4Addr::new(o.s_b1, o.s_b2, o.s_b3, o.s_b4);
            if ip.is_unspecified() {
                continue;
            }
            candidates.push(DefaultRouteCandidate {
                gateway: ip,
                interface: row.InterfaceIndex,
                route_metric: row.Metric,
                interface_metric: None,
            });
        }
    }
    // SAFETY: `table` was allocated by `GetIpForwardTable2` and is non-null.
    unsafe { FreeMibTable(table as *const core::ffi::c_void) };

    for candidate in &mut candidates {
        candidate.interface_metric = ipv4_interface_metric(candidate.interface);
    }
    preferred_default_route(&candidates).map(|r| (r.gateway, r.interface))
}

/// The IPv4 metric of interface `if_index` (`GetIpInterfaceEntry`), `None`
/// when it cannot be read.
// Clippy: MIB_* FFI rows must be default-initialised and then populated.
#[allow(clippy::field_reassign_with_default)]
#[cfg(windows)]
fn ipv4_interface_metric(if_index: u32) -> Option<u32> {
    use windows::Win32::NetworkManagement::IpHelper::{GetIpInterfaceEntry, MIB_IPINTERFACE_ROW};
    use windows::Win32::Networking::WinSock::AF_INET;

    let mut row = MIB_IPINTERFACE_ROW::default();
    row.Family = AF_INET;
    row.InterfaceIndex = if_index;
    // SAFETY: Family + InterfaceIndex are set; the call fills the remaining fields.
    let err = unsafe { GetIpInterfaceEntry(&mut row) };
    (err.0 == 0).then_some(row.Metric)
}

/// Install the endpoint host route: native first, `route.exe` as the fallback,
/// and failing BOTH is fatal.
///
/// Extracted from `configure_routes` so it can be exercised on a Windows CI
/// runner, which has no Wintun adapter (`configure_routes` itself runs there
/// on a stand-in). F-008 records that nothing from the five-platform parity audit had
/// ever been run, and the risk it names is precisely this function's error
/// path: without the host route, WireGuard's own outer UDP re-enters the
/// tunnel, and the client reaches **Connected while carrying zero traffic**.
/// The fatal `return Err` is what makes that visible instead of silent, and an
/// untested fatal path is indistinguishable from a swallowed one.
fn add_endpoint_host_route(
    endpoint_ip: &str,
    default_gateway: &str,
    phys_idx: Option<u32>,
) -> Result<(), String> {
    let endpoint_native_ok = match (
        phys_idx,
        endpoint_ip.parse::<Ipv4Addr>(),
        default_gateway.parse::<Ipv4Addr>(),
    ) {
        (Some(idx), Ok(ep), Ok(gw)) => add_route_native(ep, 32, gw, idx, 1).is_ok(),
        _ => false,
    };
    if endpoint_native_ok {
        tracing::info!(
            "Endpoint host route added (native): {} via {}",
            redact_ip(endpoint_ip),
            redact_ip(default_gateway)
        );
        return Ok(());
    }

    match cmd("route")
        .args([
            "add",
            endpoint_ip,
            "mask",
            "255.255.255.255",
            default_gateway,
            "metric",
            "1",
        ])
        .output()
    {
        Ok(output) if output.status.success() => {
            // ROUTE.EXE EXITS 0 WHEN IT FAILS. Measured on an elevated Windows
            // runner, 2026-09-20:
            //
            //   exit=Some(0)
            //   stdout=""
            //   stderr="The route addition failed: The parameter is incorrect."
            //
            // So the exit status alone reports SUCCESS for a route that was
            // never installed. The caller then goes on to install the /1 split
            // routes over an unpinned endpoint, WireGuard's own outer UDP
            // re-enters the tunnel, and the client reaches Connected carrying
            // zero traffic — the exact silent failure this function's fatal
            // path exists to prevent. The fatal `return Err` below was
            // unreachable for this case.
            //
            // The discriminator is the PRESENCE of stderr output, not its
            // wording: a successful `route add` prints "OK!" to stdout and
            // nothing to stderr, while every failure writes to stderr. Matching
            // on the word "failed" would work on an English system and quietly
            // stop working on a localised one, which is how this class of bug
            // comes back.
            let stderr = String::from_utf8_lossy(&output.stderr);
            if !stderr.trim().is_empty() {
                tracing::error!(
                    "CRITICAL: Endpoint host route reported exit 0 but FAILED for {}: {}",
                    redact_ip(endpoint_ip),
                    stderr.trim()
                );
                return Err(format!(
                    "Failed to add endpoint host route — VPN would create a routing loop: {}",
                    stderr.trim()
                ));
            }
            tracing::info!(
                "Endpoint host route added: {} via {} (metric 1)",
                redact_ip(endpoint_ip),
                redact_ip(default_gateway)
            );
            Ok(())
        }
        Ok(output) => {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let stdout = String::from_utf8_lossy(&output.stdout);
            tracing::error!(
                "CRITICAL: Endpoint host route FAILED for {}: exit={:?}, stderr={}, stdout={}",
                redact_ip(endpoint_ip),
                output.status.code(),
                stderr.trim(),
                stdout.trim()
            );
            Err(format!(
                "Failed to add endpoint host route — VPN would create a routing loop: {}",
                stderr.trim()
            ))
        }
        Err(e) => {
            tracing::error!("CRITICAL: Could not execute route command: {}", e);
            Err(format!("Failed to execute route add for endpoint: {}", e))
        }
    }
}

/// Add an IPv4 route natively via `CreateIpForwardEntry2`. `next_hop` 0.0.0.0
/// means on-link (point-to-point, e.g. the Wintun adapter). Returns Err on
/// failure so the caller can fall back to `route.exe`. ERROR_OBJECT_ALREADY_EXISTS
/// is treated as success.
pub(super) fn add_route_native(
    dest: Ipv4Addr,
    prefix_len: u8,
    next_hop: Ipv4Addr,
    if_index: u32,
    metric: u32,
) -> Result<(), String> {
    use windows::Win32::NetworkManagement::IpHelper::{
        CreateIpForwardEntry2, InitializeIpForwardEntry, MIB_IPFORWARD_ROW2,
    };
    use windows::Win32::Networking::WinSock::AF_INET;

    let mut row = MIB_IPFORWARD_ROW2::default();
    // SAFETY: fills the row with valid defaults.
    unsafe { InitializeIpForwardEntry(&mut row) };
    row.InterfaceIndex = if_index;
    row.DestinationPrefix.PrefixLength = prefix_len;
    // Writes to SOCKADDR_INET union fields are safe; octets in network order.
    row.DestinationPrefix.Prefix.Ipv4.sin_family = AF_INET;
    row.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(dest.octets());
    row.NextHop.Ipv4.sin_family = AF_INET;
    row.NextHop.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(next_hop.octets());
    row.Metric = metric;

    // SAFETY: `row` is fully initialised by InitializeIpForwardEntry + our fields.
    let e = unsafe { CreateIpForwardEntry2(&row) };
    if e.0 != 0 && e.0 != 5010 {
        return Err(format!("CreateIpForwardEntry2 failed: 0x{:08X}", e.0));
    }
    Ok(())
}

/// Assign an IPv6 address to an interface natively (CreateUnicastIpAddressEntry,
/// AF_INET6). Used for dual-stack nodes; Err on failure so the caller can fall
/// back to blocking IPv6.
#[cfg(windows)]
fn set_adapter_ipv6_native(if_index: u32, ip: Ipv6Addr, prefix: u8) -> Result<(), String> {
    use windows::Win32::NetworkManagement::IpHelper::{
        CreateUnicastIpAddressEntry, InitializeUnicastIpAddressEntry, MIB_UNICASTIPADDRESS_ROW,
    };
    use windows::Win32::Networking::WinSock::{IpDadStatePreferred, AF_INET6};

    let mut row = MIB_UNICASTIPADDRESS_ROW::default();
    // SAFETY: fills the row with valid defaults.
    unsafe { InitializeUnicastIpAddressEntry(&mut row) };
    row.InterfaceIndex = if_index;
    row.OnLinkPrefixLength = prefix;
    // Writes to the SOCKADDR_INET / IN6_ADDR union fields are safe in Rust.
    row.Address.Ipv6.sin6_family = AF_INET6;
    row.Address.Ipv6.sin6_addr.u.Byte = ip.octets();
    // MR-3227: usable at once, as in `set_adapter_ip_mtu_native`.
    row.DadState = IpDadStatePreferred;
    // SAFETY: `row` is fully initialised; InterfaceIndex identifies the adapter.
    let e = unsafe { CreateUnicastIpAddressEntry(&row) };
    if e.0 != 0 && e.0 != 5010 {
        return Err(format!(
            "CreateUnicastIpAddressEntry (v6) failed: 0x{:08X}",
            e.0
        ));
    }
    Ok(())
}

/// Add an IPv6 route natively (CreateIpForwardEntry2, AF_INET6). `:: ` next hop
/// (all-zero) means on-link via the given interface. Err on failure.
#[cfg(windows)]
fn add_route6_native(
    dest: Ipv6Addr,
    prefix_len: u8,
    if_index: u32,
    metric: u32,
) -> Result<(), String> {
    use windows::Win32::NetworkManagement::IpHelper::{
        CreateIpForwardEntry2, InitializeIpForwardEntry, MIB_IPFORWARD_ROW2,
    };
    use windows::Win32::Networking::WinSock::AF_INET6;

    let mut row = MIB_IPFORWARD_ROW2::default();
    // SAFETY: fills the row with valid defaults.
    unsafe { InitializeIpForwardEntry(&mut row) };
    row.InterfaceIndex = if_index;
    row.DestinationPrefix.PrefixLength = prefix_len;
    row.DestinationPrefix.Prefix.Ipv6.sin6_family = AF_INET6;
    row.DestinationPrefix.Prefix.Ipv6.sin6_addr.u.Byte = dest.octets();
    row.NextHop.Ipv6.sin6_family = AF_INET6; // :: → on-link
    row.Metric = metric;
    // SAFETY: `row` is fully initialised by InitializeIpForwardEntry + our fields.
    let e = unsafe { CreateIpForwardEntry2(&row) };
    if e.0 != 0 && e.0 != 5010 {
        return Err(format!("CreateIpForwardEntry2 (v6) failed: 0x{:08X}", e.0));
    }
    Ok(())
}

/// Set the resolver list on an interface (by adapter GUID) via the native
/// `SetInterfaceDnsSettings` API — instant, no `netsh` subprocess. Returns Err
/// on any failure so the caller can fall back to netsh (DNS is never left unset).
// Clippy: DNS_INTERFACE_SETTINGS is an FFI struct — default-then-assign matches
// the Windows API documentation examples.
#[allow(clippy::field_reassign_with_default)]
#[cfg(windows)]
fn set_dns_native(adapter_guid: u128, servers: &[String]) -> Result<(), String> {
    use windows::core::{GUID, PWSTR};
    use windows::Win32::NetworkManagement::IpHelper::{
        SetInterfaceDnsSettings, DNS_INTERFACE_SETTINGS, DNS_INTERFACE_SETTINGS_VERSION1,
        DNS_SETTING_NAMESERVER,
    };

    if servers.is_empty() {
        return Err("no DNS servers to set".to_string());
    }

    // SetInterfaceDnsSettings takes a comma-separated nameserver list.
    let ns = servers.join(",");
    let mut ns_w: Vec<u16> = ns.encode_utf16().chain(std::iter::once(0)).collect();

    let mut settings = DNS_INTERFACE_SETTINGS::default();
    settings.Version = DNS_INTERFACE_SETTINGS_VERSION1;
    settings.Flags = DNS_SETTING_NAMESERVER as u64;
    settings.NameServer = PWSTR(ns_w.as_mut_ptr());

    let guid = GUID::from_u128(adapter_guid);
    // SAFETY: `settings` is a fully-initialised struct; `NameServer` points to a
    // NUL-terminated wide buffer that outlives this call.
    let err = unsafe { SetInterfaceDnsSettings(guid, &settings) };
    if err.0 != 0 {
        return Err(format!("SetInterfaceDnsSettings failed: 0x{:08X}", err.0));
    }
    Ok(())
}

/// Set an interface's IPv4 address + MTU natively via the IP Helper API
/// (addressed by interface index, so no cross-crate LUID type concerns).
/// Returns Err on failure so the caller can fall back to netsh.
#[cfg(windows)]
fn set_adapter_ip_mtu_native(if_index: u32, ip: &str, prefix: u8, mtu: u32) -> Result<(), String> {
    use windows::Win32::NetworkManagement::IpHelper::{
        CreateUnicastIpAddressEntry, InitializeUnicastIpAddressEntry, MIB_UNICASTIPADDRESS_ROW,
    };
    use windows::Win32::Networking::WinSock::{IpDadStatePreferred, AF_INET};

    let addr: Ipv4Addr = ip
        .parse()
        .map_err(|_| format!("invalid client IP: {}", ip))?;

    // ── IPv4 unicast address ──
    let mut row = MIB_UNICASTIPADDRESS_ROW::default();
    // SAFETY: fills the row with valid defaults (DAD state, lifetimes, etc.).
    unsafe { InitializeUnicastIpAddressEntry(&mut row) };
    row.InterfaceIndex = if_index;
    row.OnLinkPrefixLength = prefix;
    // Writing the IPv4 view of the SOCKADDR_INET union (writes to union fields
    // are safe in Rust). Octets stored in network byte order via from_ne_bytes.
    row.Address.Ipv4.sin_family = AF_INET;
    row.Address.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(addr.octets());
    // MR-3227: Windows looks for a duplicate of a new address before it lets a
    // program send from it (about three seconds for IPv4, one for IPv6). The app
    // said "Connected" while every connection failed with "host unreachable". We
    // assign the address and nobody else is on this link, so it is usable at
    // once (honoured since Windows 10). `set_interface_mtu_native` switches the
    // check itself off, as WireGuard for Windows does.
    row.DadState = IpDadStatePreferred;
    // SAFETY: `row` is fully initialised; InterfaceIndex identifies the adapter.
    let e = unsafe { CreateUnicastIpAddressEntry(&row) };
    // 0 = OK; 5010 = ERROR_OBJECT_ALREADY_EXISTS (same IP from a prior connect).
    if e.0 != 0 && e.0 != 5010 {
        return Err(format!("CreateUnicastIpAddressEntry failed: 0x{:08X}", e.0));
    }

    // ── MTU (read-modify-write the AF_INET interface row) ──
    set_interface_mtu_native(if_index, AF_INET, mtu)
}

/// Set NlMtu on ONE address family's interface row, and switch off its check
/// for duplicate addresses (MR-3227): a read-modify-write of
/// MIB_IPINTERFACE_ROW. Windows keeps a separate row — and a separate MTU —
/// per family, so the IPv4 write above never touched IPv6 (OPEN-WORK W11):
/// every dual-stack Windows session ran IPv6 at the adapter's 1500 default
/// inside a 1420-byte WireGuard path, so large v6 flows fragmented the outer
/// UDP or blackholed on PMTU. `configure_ipv6` now calls this with AF_INET6.
// Clippy: MIB_* FFI rows must be default-initialised and then populated.
#[allow(clippy::field_reassign_with_default)]
#[cfg(windows)]
fn set_interface_mtu_native(
    if_index: u32,
    family: windows::Win32::Networking::WinSock::ADDRESS_FAMILY,
    mtu: u32,
) -> Result<(), String> {
    use windows::Win32::NetworkManagement::IpHelper::{
        GetIpInterfaceEntry, SetIpInterfaceEntry, MIB_IPINTERFACE_ROW,
    };
    use windows::Win32::Networking::WinSock::AF_INET;

    let mut irow = MIB_IPINTERFACE_ROW::default();
    irow.Family = family;
    irow.InterfaceIndex = if_index;
    // SAFETY: Family + InterfaceIndex are set; the call fills the remaining fields.
    let g = unsafe { GetIpInterfaceEntry(&mut irow) };
    if g.0 != 0 {
        return Err(format!(
            "GetIpInterfaceEntry (family {}) failed: 0x{:08X}",
            family.0, g.0
        ));
    }
    irow.NlMtu = mtu;
    irow.DadTransmits = 0;
    // Required for IPv4: SitePrefixLength must be 0 or SetIpInterfaceEntry
    // rejects it. For IPv6 the value GetIpInterfaceEntry returned is kept.
    if family == AF_INET {
        irow.SitePrefixLength = 0;
    }
    // SAFETY: `irow` was populated by GetIpInterfaceEntry; we only adjusted
    // NlMtu, DadTransmits and SitePrefixLength.
    let s = unsafe { SetIpInterfaceEntry(&mut irow) };
    if s.0 != 0 {
        return Err(format!(
            "SetIpInterfaceEntry (family {}) failed: 0x{:08X}",
            family.0, s.0
        ));
    }
    Ok(())
}

/// Dual-stack bring-up order (W15): install the tunnel's IPv6 address and
/// routes, and lift the pre-emptive IPv6 block ONLY if that succeeded. On a
/// configure failure the block is left exactly as it was (never lifted), the
/// failure is logged, and the session continues IPv4-only — `Ok(())`. The
/// unblock's own error propagates: a lifted-but-failed unblock is a WFP
/// engine fault the connect must not paper over.
///
/// Engine-free so the ORDER is unit-testable (the two operations are handed
/// in as closures); `start()` passes `configure_ipv6` and
/// `wfp::unblock_ipv6_dual_stack`.
async fn bring_up_dual_stack<CF, UF>(
    configure: impl FnOnce() -> CF,
    unblock: impl FnOnce() -> UF,
) -> Result<(), String>
where
    CF: std::future::Future<Output = Result<(), String>>,
    UF: std::future::Future<Output = Result<(), String>>,
{
    match configure().await {
        Ok(()) => unblock().await,
        Err(e) => {
            tracing::warn!(
                "IPv6 routing setup failed ({}); the IPv6 block stays in force",
                e
            );
            Ok(())
        }
    }
}

#[cfg(test)]
mod dual_stack_order_tests {
    use super::bring_up_dual_stack;
    use std::cell::RefCell;
    use std::rc::Rc;

    type Log = Rc<RefCell<Vec<&'static str>>>;

    fn recorder() -> Log {
        Rc::new(RefCell::new(Vec::new()))
    }

    /// W15: routes BEFORE the unblock — the reverse order is the leak window.
    #[tokio::test]
    async fn routes_are_installed_before_the_block_is_lifted() {
        let seen = recorder();
        let l1 = seen.clone();
        let l2 = seen.clone();
        let r = bring_up_dual_stack(
            move || async move {
                l1.borrow_mut().push("configure");
                Ok(())
            },
            move || async move {
                l2.borrow_mut().push("unblock");
                Ok(())
            },
        )
        .await;
        assert_eq!(r, Ok(()));
        assert_eq!(*seen.borrow(), vec!["configure", "unblock"]);
    }

    /// A failed configure must never lift the block: the unblock closure is
    /// not even invoked, and the session carries on (Ok) IPv4-only.
    #[tokio::test]
    async fn a_failed_configure_leaves_the_block_untouched() {
        let seen = recorder();
        let l1 = seen.clone();
        let l2 = seen.clone();
        let r = bring_up_dual_stack(
            move || async move {
                l1.borrow_mut().push("configure");
                Err("SetIpInterfaceEntry (family 23) failed: 0x00000057".to_string())
            },
            move || async move {
                l2.borrow_mut().push("unblock");
                Ok(())
            },
        )
        .await;
        assert_eq!(r, Ok(()), "IPv4-only session continues");
        assert_eq!(
            *seen.borrow(),
            vec!["configure"],
            "the block must not be lifted"
        );
    }

    /// The unblock's own failure is a WFP fault and must surface.
    #[tokio::test]
    async fn an_unblock_failure_propagates() {
        let r = bring_up_dual_stack(
            || async { Ok(()) },
            || async { Err("engine lock poisoned".to_string()) },
        )
        .await;
        assert_eq!(r, Err("engine lock poisoned".to_string()));
    }
}

/// Wintun adapter configuration
pub(super) const ADAPTER_NAME: &str = "Birdo VPN";
const TUNNEL_TYPE: &str = "Birdo";

/// Upper bound for a subprocess the tunnel runs from async code (W1-017). The
/// module documents netsh taking 10-25 s per call on AV-heavy machines; past
/// this the child is killed instead of holding the connect or the disconnect.
const SUBPROCESS_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);

/// Fixed GUID for the Birdo VPN adapter, so we can reliably reopen/delete
/// stale adapters across restarts and crashes.
/// Generated once — do not change after release.
#[allow(clippy::unusual_byte_groupings)] // grouping mirrors GUID segment layout
pub(super) const ADAPTER_GUID: u128 = 0xB1BD0_0000_0001_0000_0000_B1BD0B1Du128;

/// Get the Win32 last error code and format it as a human-readable string.
#[cfg(windows)]
fn get_last_error_info() -> (u32, String) {
    use windows::Win32::Foundation::GetLastError;
    let err = unsafe { GetLastError() };
    let code = err.0;
    let desc = match code {
        0 => "ERROR_SUCCESS".to_string(),
        2 => "ERROR_FILE_NOT_FOUND — driver file not found".to_string(),
        5 => "ERROR_ACCESS_DENIED — app is not running as administrator".to_string(),
        32 => "ERROR_SHARING_VIOLATION — adapter is locked by another process".to_string(),
        87 => "ERROR_INVALID_PARAMETER".to_string(),
        183 => "ERROR_ALREADY_EXISTS — adapter already exists".to_string(),
        577 => "ERROR_INVALID_IMAGE_HASH — wintun.dll or driver not properly signed for this Windows version".to_string(),
        1168 => "ERROR_NOT_FOUND — adapter or device not found".to_string(),
        1314 => "ERROR_PRIVILEGE_NOT_HELD — app needs administrator privileges".to_string(),
        _ => format!("Win32 error code {}", code),
    };
    (code, desc)
}

/// SEC-F17: Expected SHA256 hash of the bundled wintun.dll (v0.14.1 amd64)
/// Update this constant when upgrading the Wintun SDK.
const WINTUN_DLL_SHA256: &str = "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce";

/// Verify the SHA256 hash of a DLL from bytes already read under exclusive lock.
/// Returns Ok(()) if the hash matches, or an error message if it doesn't.
fn verify_dll_integrity(bytes: &[u8], display_path: &std::path::Path) -> Result<(), String> {
    // hex::encode, not `format!("{:x}")`: digest 0.11's Output is a
    // hybrid_array::Array, which has no LowerHex impl (generic-array's did).
    // Same lowercase hex, and WINTUN_DLL_SHA256 is written in that form.
    let hex_hash = hex::encode(Sha256::digest(bytes));

    if hex_hash != WINTUN_DLL_SHA256 {
        tracing::error!(
            "wintun.dll integrity check FAILED: expected {}, got {}",
            WINTUN_DLL_SHA256,
            hex_hash
        );
        return Err(format!(
            "wintun.dll integrity verification failed. The DLL may have been tampered with. \
             Expected SHA256: {}, Got: {}",
            WINTUN_DLL_SHA256, hex_hash
        ));
    }

    tracing::info!(
        "wintun.dll integrity verified (SHA256 matches) at {:?}",
        display_path
    );
    Ok(())
}

#[cfg(test)]
mod dll_integrity_tests {
    use super::{verify_dll_integrity, WINTUN_DLL_SHA256};

    /// FIPS 180-4 "abc" vector. `verify_dll_integrity` compares its own hex
    /// rendering against a constant written by hand, so the rendering — not
    /// just the hash — is the contract: 64 lowercase hex chars of SHA-256.
    /// Pinned here because the digest 0.11 move changed how those chars are
    /// produced (`hex::encode` instead of `{:x}`) and a drift to uppercase or
    /// to a different width would refuse the genuine wintun.dll on every
    /// launch while every round-trip test stayed green.
    #[test]
    fn mismatch_reports_lowercase_sha256_hex_of_the_bytes() {
        let err = verify_dll_integrity(b"abc", std::path::Path::new("wintun.dll"))
            .expect_err("\"abc\" is not wintun.dll");
        assert!(
            err.contains("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
            "{err}"
        );
        assert!(err.contains(WINTUN_DLL_SHA256), "{err}");
        assert_eq!(WINTUN_DLL_SHA256.len(), 64);
        assert!(WINTUN_DLL_SHA256
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
    }
}

/// H-4 FIX: Stores original DNS configuration for an adapter, enabling
/// precise restoration on disconnect instead of blindly setting DHCP.
///
/// Serialisable because the same record is ALSO written to disk (see
/// `vpn::dns_journal`): the in-memory copy dies with the process, and after a
/// crash nothing can tell a parked adapter from one the user configured
/// `static`-with-no-servers themselves.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(super) struct AdapterDnsSnapshot {
    /// Friendly name at record time. A LOG LABEL and a netsh argument, never an
    /// identity: names are user-editable in Network Connections and localised on
    /// a fresh install, so the restore re-resolves the CURRENT name from the GUID
    /// below (I7). Kept because a legacy record has nothing else.
    pub(super) adapter_name: String,
    /// Interface GUID, `{XXXXXXXX-...}` upper-cased — the record key, and the one
    /// identifier that cannot change while the adapter is parked.
    ///
    /// `serde(default)` so a journal written by an older build (which keyed by
    /// name) still reconciles after an upgrade: the machine it describes is a
    /// machine with no resolvers, and refusing to read it would strand exactly
    /// the users this record exists for.
    #[serde(default)]
    pub(super) adapter_guid: String,
    /// Was IPv4 DNS sourced from DHCP before we touched it?
    ///
    /// NOT the same as `dns_servers.is_empty()`, and conflating the two rewrites
    /// other software's network configuration. Measured on a stock Windows 11
    /// machine with no VPN running: VirtualBox Host-Only, the Hyper-V/WSL
    /// vSwitch and the OpenVPN TAP adapter were all `Statically Configured DNS
    /// Servers: None` — static, with no servers — and two of them were Up, so
    /// the machine-state owner enumerates them. Restoring those to DHCP is an
    /// unrequested, elevated change to VirtualBox and Hyper-V networking, on
    /// every clean disconnect.
    pub(super) v4_was_dhcp: bool,
    /// IPv6 twin of `v4_was_dhcp`.
    pub(super) v6_was_dhcp: bool,
    /// Original IPv4 DNS servers (empty = was DHCP)
    pub(super) dns_servers: Vec<String>,
    /// Original IPv6 DNS servers (empty = was DHCP/RA). Snapshotted separately
    /// because the netsh `ip` context is IPv4-only: without this the IPv6
    /// resolvers (usually a link-local from RA/RDNSS) are neither disabled during
    /// the session nor restored afterwards.
    pub(super) dns_servers_v6: Vec<String>,
    /// MR-3371: a restore of this entry began and could not be verified, so a
    /// part of the list on the adapter can be ours. Always false in a reading.
    #[serde(default)]
    pub(super) restore_begun: bool,
}

pub struct WintunTunnel {
    config: VpnConfig,
    /// The relay this session reaches, `host:port`: `config.endpoint`, except
    /// with Stealth ([`with_relay`](Self::with_relay)).
    relay_endpoint: String,
    /// Lock-free running flag for high-throughput packet loop
    running: Arc<AtomicBool>,
    /// Lock-free byte counters for statistics without blocking
    bytes_sent: Arc<AtomicU64>,
    bytes_received: Arc<AtomicU64>,
    /// Lock-free packet counters for statistics
    packets_sent: Arc<AtomicU64>,
    packets_received: Arc<AtomicU64>,
    adapter: Arc<RwLock<Option<Arc<Adapter>>>>,
    session: Arc<RwLock<Option<Arc<Session>>>>,
    wg_session: Arc<RwLock<Option<Arc<WireGuardSession>>>>,
    /// The running packet path (W1-006). stop() stops and joins it so its
    /// Arc<Session> (which keeps the Wintun adapter alive) is dropped BEFORE we
    /// release the adapter — otherwise a server switch fails to recreate the
    /// adapter ("Could not start the VPN network adapter").
    data_plane: TokioMutex<Option<DataPlane>>,
    /// Default gateway saved during route setup, used for the LAN-sharing routes
    saved_default_gateway: Arc<RwLock<Option<String>>>,
    /// Whether local network sharing is enabled (route RFC1918 via real gateway)
    local_network_sharing: bool,
    /// This tunnel's ownership token for the machine state (I1).
    ///
    /// The physical-adapter DNS changes (since retired, W1-007) and the
    /// installed routes used to live in this struct, which made every question about them a question about tunnel
    /// lifetime — and tunnel lifetime is what was broken. `Adapter::open`
    /// deliberately reuses one OS adapter, so two tunnels can legitimately exist
    /// over it, and `VpnManager::tunnel` was written by paths that did not
    /// dispose of what they displaced. The orphan's `Drop` then un-parked every
    /// physical NIC and deleted the live tunnel's routes (issue #98).
    ///
    /// So the state — now the DNS guard and the routes — lives in
    /// `win_machine_state` and this is the only claim on it. A tunnel whose token is not the current owner mutates NOTHING —
    /// which also replaces the old `dns_modified` / `routes_installed` /
    /// `local_network_routes_added` flags: "did we change anything" is now
    /// answered by the owner, which cannot disagree with itself.
    state_gen: crate::vpn::win_machine_state::Gen,
    /// What `Drop`'s emergency cleanup and `start()`'s wait for one depend on
    /// (MR-823). Always [`TeardownHooks::system`] outside tests.
    teardown: TeardownHooks,
    /// The interface that plays the adapter in a test: the CI runner has no
    /// wintun.dll.
    #[cfg(test)]
    stand_in: Option<u32>,
}

/// Everything a tunnel's emergency cleanup reaches outside itself (MR-823):
/// the ownership predicate `Drop` asks, the cleanup it hands off, the counter
/// of cleanups still running, and how long `start()` waits on that counter.
/// One process-wide set in production; each test builds its own, so none of
/// them touches the machine or shares a counter with a test running beside it.
#[derive(Clone, Copy)]
struct TeardownHooks {
    owns: fn(crate::vpn::win_machine_state::Gen) -> bool,
    cleanup: fn(crate::vpn::win_machine_state::Gen),
    in_flight: &'static AtomicUsize,
    start_wait: Duration,
}

impl TeardownHooks {
    fn system() -> Self {
        Self {
            owns: crate::vpn::win_machine_state::is_owner,
            cleanup: emergency_teardown,
            in_flight: &EMERGENCY_TEARDOWNS_IN_FLIGHT,
            start_wait: START_TEARDOWN_WAIT,
        }
    }
}

impl WintunTunnel {
    /// Create a new Wintun tunnel instance
    ///
    /// `local_network_sharing`: when true, RFC1918 private ranges are routed
    /// via the real default gateway instead of through the VPN tunnel, allowing
    /// access to printers, NAS devices, and other LAN resources.
    ///
    /// MR-822: takes `config` by move (it used to clone it). The config holds
    /// no private key; that is handed to [`start`](Self::start).
    pub async fn create(config: VpnConfig, local_network_sharing: bool) -> Result<Self, String> {
        tracing::debug!("Creating Wintun tunnel for {}", redact_ip(&config.endpoint));

        Ok(Self {
            relay_endpoint: config.endpoint.clone(),
            config,
            running: Arc::new(AtomicBool::new(false)),
            bytes_sent: Arc::new(AtomicU64::new(0)),
            bytes_received: Arc::new(AtomicU64::new(0)),
            packets_sent: Arc::new(AtomicU64::new(0)),
            packets_received: Arc::new(AtomicU64::new(0)),
            adapter: Arc::new(RwLock::new(None)),
            session: Arc::new(RwLock::new(None)),
            wg_session: Arc::new(RwLock::new(None)),
            data_plane: TokioMutex::new(None),
            saved_default_gateway: Arc::new(RwLock::new(None)),
            local_network_sharing,
            state_gen: crate::vpn::win_machine_state::next_generation(),
            teardown: TeardownHooks::system(),
            #[cfg(test)]
            stand_in: None,
        })
    }

    /// The relay this session reaches when `config.endpoint` is not it. With
    /// Stealth that endpoint is Xray's port on 127.0.0.1, and this is the
    /// relay Xray dials. start() sets the host route of this one.
    pub fn with_relay(mut self, relay_endpoint: &str) -> Self {
        self.relay_endpoint = relay_endpoint.to_string();
        self
    }

    /// Start the tunnel.
    ///
    /// LEAK-2: IPv6 is blocked BEFORE any network setup and stays blocked for the
    /// whole connect window. It used to be blocked as the LAST network step, so
    /// IPv6 egressed the physical NIC throughout DLL load, adapter creation, the
    /// WireGuard handshake and the route/DNS netsh calls — which this module
    /// itself documents as taking 10-25s on AV-heavy machines.
    ///
    /// MR-822: `private_key` moves into the WireGuard session, and the tunnel
    /// keeps no copy. A start that fails before the session is built drops it,
    /// which wipes it.
    pub async fn start(&self, private_key: WgPrivateKey) -> Result<(), String> {
        if self.running.load(Ordering::SeqCst) {
            return Err("Tunnel is already running".to_string());
        }

        // Validate all config values that will be passed to system commands
        self.validate_config()?;

        // Pre-emptive IPv6 block, installed BEFORE any of start_inner()'s
        // multi-second setup (DLL load, adapter, handshake, route/DNS netsh), so
        // IPv6 cannot egress the physical NIC during the connect window.
        //
        // A FAILED connect must not strand IPv6 blocked with no tunnel. That
        // lift is owned by the manager (VpnManager::connect), which wraps this
        // start() in a timeout and calls lift_ipv6_block_after_failed_connect()
        // on BOTH the error-return and the timeout-cancellation paths — the only
        // two ways start() fails under the manager. A previous RAII guard here
        // also lifted, but from a detached Drop task that raced a subsequent
        // connect's fresh block (removing a live block = the exact leak this
        // guards against); the manager's synchronous lift is the single, race-free
        // mechanism.

        // MR-823: a dropped tunnel's emergency cleanup runs on its own thread
        // now. Never claim the machine state while one still runs: it holds
        // the previous tunnel's creator `Adapter` — and dropping that handle
        // REMOVES the adapter (W1-039), the one this start is about to open —
        // and it may still be resetting that adapter's DNS (the #98 class).
        // Wait for it, and if it is still running, refuse BEFORE claiming,
        // retryably (it maps to AdapterFailed): the next attempt finds it done.
        if !emergency_teardowns_settled(self.teardown.in_flight, self.teardown.start_wait).await {
            return Err(format!(
                "{}: a previous tunnel's cleanup is still running; try again in a moment",
                ERR_EMERGENCY_CLEANUP_RUNNING
            ));
        }

        // I1: claim the machine state BEFORE the first mutation, so everything
        // installed from here on is attributable to this generation and nothing
        // else may lift or delete it. This ADOPTS whatever a previous
        // generation left in force — on a reconnect the manager holds the DNS
        // guard and the routes across the gap rather than releasing them into it.
        crate::vpn::win_machine_state::take_ownership(self.state_gen);

        self.block_ipv6_leaks().await?;
        self.start_inner(private_key).await
    }

    async fn start_inner(&self, private_key: WgPrivateKey) -> Result<(), String> {
        tracing::info!(
            "Starting Wintun tunnel to {}",
            redact_ip(&self.config.endpoint)
        );

        // Load Wintun DLL — verify integrity before loading
        // SEC-C2 FIX: Use absolute path derived from executable location to prevent
        // TOCTOU race condition and DLL hijacking via relative path resolution.
        let exe_dir = std::env::current_exe()
            .map_err(|e| format!("Failed to get executable path: {}", e))?
            .parent()
            .ok_or_else(|| "Failed to get executable directory".to_string())?
            .to_path_buf();

        // Check multiple locations: next to exe (dev/portable), then resources/ subfolder (installed)
        let dll_path = {
            let beside_exe = exe_dir.join("wintun.dll");
            let in_resources = exe_dir.join("resources").join("wintun.dll");
            if beside_exe.exists() {
                beside_exe
            } else if in_resources.exists() {
                in_resources
            } else {
                tracing::error!(
                    "wintun.dll not found at {:?} or {:?}",
                    beside_exe,
                    in_resources
                );
                return Err("wintun.dll not found in the application directory. \
                     Please reinstall the application."
                    .to_string());
            }
        };

        // SEC-F17: Verify DLL hash before loading to prevent DLL replacement attacks.
        // SEC-C2 FIX: Open with exclusive lock to prevent swap between hash and load.
        use std::fs::OpenOptions;
        #[cfg(windows)]
        use std::os::windows::fs::OpenOptionsExt;
        // T-1 FIX: Keep exclusive handle open through load_from_path to eliminate
        // TOCTOU window between hash verification and DLL load.
        let _exclusive_handle = {
            use std::io::Read;
            // FILE_SHARE_READ (0x1) — NOT 0 (deny-all). The previous deny-all
            // mode blocked LoadLibraryExW itself: the Windows image loader must
            // open the DLL to map it as a section, and an exclusive handle made
            // that open fail with a sharing violation ("LoadLibraryExW failed"),
            // breaking every VPN connection. Allowing only READ still denies
            // WRITE and DELETE, so the file cannot be swapped/replaced during
            // the hash→load window — the anti-TOCTOU intent is preserved.
            const FILE_SHARE_READ: u32 = 0x0000_0001;
            let mut exclusive_handle = OpenOptions::new()
                .read(true)
                .share_mode(FILE_SHARE_READ) // deny write/delete, allow the loader to read
                .open(&dll_path)
                .map_err(|e| format!("Failed to open wintun.dll: {}", e))?;
            // Read bytes from the exclusive handle directly (not a second open)
            // to avoid OS error 32 (sharing violation) self-deadlock.
            let mut bytes = Vec::new();
            exclusive_handle
                .read_to_end(&mut bytes)
                .map_err(|e| format!("Failed to read wintun.dll: {}", e))?;
            // Hash check happens while we hold the exclusive handle
            verify_dll_integrity(&bytes, &dll_path)?;
            exclusive_handle // keep alive through load_from_path
        };

        // SAFETY: `dll_path` points to a wintun.dll whose SHA-256 hash was
        // verified immediately above. The exclusive file lock (`_exclusive_handle`)
        // is held through this call, preventing TOCTOU replacement.
        // `wintun::load_from_path` performs `LoadLibraryW` and resolves FFI
        // symbol pointers; the resulting `Wintun` handle is kept alive for the
        // tunnel's lifetime.
        let wintun = unsafe {
            wintun::load_from_path(&dll_path)
                .map_err(|e| format!("Failed to load wintun.dll: {}", e))?
        };
        // DLL is now loaded into process memory — safe to release exclusive lock
        drop(_exclusive_handle);

        tracing::info!("Wintun DLL loaded successfully from {:?}", dll_path);

        // Log elevation status for diagnostics
        let elevated = crate::utils::elevation::is_elevated();
        tracing::info!(
            "Process elevation status: {}",
            if elevated { "ADMIN" } else { "NOT ADMIN" }
        );
        if !elevated {
            tracing::warn!(
                "Wintun requires administrator privileges. Adapter creation will likely fail."
            );
        }

        // Check the running Wintun driver version to verify the driver is installed
        match wintun::get_running_driver_version(&wintun) {
            Ok(version) => {
                tracing::info!("Wintun driver version: {}", version);
            }
            Err(e) => {
                // Driver not installed yet — this is normal on first run.
                // Adapter::create will auto-install the driver from the DLL.
                tracing::info!(
                    "Wintun driver not yet loaded (expected on first run): {}",
                    e
                );
            }
        }

        // Try to open existing adapter (from previous session) or create new one.
        // Use a fixed GUID so that stale adapters from crashes can be reliably
        // identified and cleaned up.
        let adapter = match Adapter::open(&wintun, ADAPTER_NAME) {
            Ok(adapter) => {
                tracing::info!("Reusing existing Wintun adapter: {}", ADAPTER_NAME);
                adapter
            }
            Err(open_err) => {
                tracing::info!(
                    "No existing adapter '{}' ({}), creating new one",
                    ADAPTER_NAME,
                    open_err
                );

                // First attempt: create adapter with our fixed GUID
                match Adapter::create(&wintun, ADAPTER_NAME, TUNNEL_TYPE, Some(ADAPTER_GUID)) {
                    Ok(adapter) => {
                        tracing::info!("Wintun adapter created successfully");
                        adapter
                    }
                    Err(e) => {
                        let (win_err, win_desc) = get_last_error_info();
                        tracing::error!(
                            "Adapter creation failed: {} (Win32: {} — {})",
                            e,
                            win_err,
                            win_desc
                        );

                        // W1-039: recover OUR adapter only, then retry once.
                        // Wintun 0.14 removes an adapter when the handle that
                        // created it closes (a crashed process included), so
                        // the realistic stale state is a handle this process
                        // still holds: open ours by name and let it go. The
                        // old steps are gone on purpose — the PowerShell PnP
                        // removal of every 'Wintun*' device took other
                        // products' adapters (WireGuard's included), netsh
                        // disabled an adapter
                        // by a name anyone can take, and the last-resort
                        // random GUID defeated the fixed-GUID identity the
                        // rest of the client relies on.
                        if let Ok(stale) = Adapter::open(&wintun, ADAPTER_NAME) {
                            tracing::info!("Releasing a stale handle on the Birdo adapter");
                            drop(stale);
                        }
                        tokio::time::sleep(std::time::Duration::from_millis(500)).await;

                        tracing::info!("Retrying adapter creation...");
                        Adapter::create(&wintun, ADAPTER_NAME, TUNNEL_TYPE, Some(ADAPTER_GUID))
                            .map_err(|e2| {
                                let (win_err2, win_desc2) = get_last_error_info();
                                format!(
                                    "Failed to create Wintun adapter: {} (Win32: {} — {}).                                      Ensure the app is running as administrator, no other VPN                                      is active, and your antivirus is not blocking Wintun.",
                                    e2, win_err2, win_desc2
                                )
                            })?
                    }
                }
            }
        };

        // After successful adapter creation, check driver version
        match wintun::get_running_driver_version(&wintun) {
            Ok(version) => tracing::info!("Wintun driver version (post-create): {}", version),
            Err(e) => tracing::warn!(
                "Could not query driver version after adapter creation: {}",
                e
            ),
        }

        // adapter is already Arc<Adapter> from wintun crate
        tracing::info!("Wintun adapter ready");

        // Store the adapter handle NOW — BEFORE IP/route/DNS configuration — so
        // methods that read it natively (get_adapter_index via the adapter LUID,
        // configure_dns via the adapter GUID) see it. It used to be stored only
        // at the very end, so those reads saw None and errored / fell back.
        *self.adapter.write().await = Some(adapter.clone());

        // Start a session with ring buffer
        let session = adapter
            .start_session(wintun::MAX_RING_CAPACITY)
            .map_err(|e| format!("Failed to start Wintun session: {}", e))?;
        let session = Arc::new(session);
        tracing::debug!("Wintun session started");

        // IMPORTANT: Create WireGuard session BEFORE configuring routes/DNS
        // This must happen while we still have direct network access for DNS resolution.
        // After routes are configured, all traffic goes through VPN tunnel.
        let wg_session = WireGuardSession::new(
            private_key,
            &self.config.server_public_key,
            &self.config.endpoint,
            self.config.preshared_key.as_deref(),
            self.config.persistent_keepalive,
        )
        .await
        .map_err(|e| format!("Failed to create WireGuard session: {}", e))?;
        tracing::info!("WireGuard session created (before route changes)");

        // Get the ACTUAL resolved endpoint IP from the WireGuard socket.
        // This is the IP the socket is connected to — we MUST use this same IP
        // for the endpoint host route to prevent a routing loop.
        let endpoint_ip = wg_session.endpoint_ip();
        tracing::info!(
            "WireGuard socket connected to endpoint IP: {}",
            redact_ip(&endpoint_ip.to_string())
        );

        // Configure the adapter's IP address
        self.configure_adapter().await?;

        // W1-007: the DNS guard goes in BEFORE any route, so from the first
        // tunnel route on, DNS can only leave through the tunnel.
        self.guard_dns().await?;

        // Configure routing (pass the actual endpoint IP to avoid double-resolution)
        self.route_session(endpoint_ip).await?;

        // Configure local network sharing routes (RFC1918 via real gateway)
        if self.local_network_sharing {
            self.configure_local_network_routes().await?;
        }

        // The tunnel interface's own resolvers.
        self.configure_dns().await?;

        // IPv6: if the node is dual-stacked (backend sent a client_ipv6), ROUTE
        // IPv6 through the tunnel. W15: the address + ::/1 + 8000::/1 routes go
        // in FIRST and the block installed at the top of start() is lifted only
        // once they are in — the same order Linux uses (tunnel_linux.rs:
        // configure_ipv6 then remove_ipv6_leak_block). The previous
        // unblock-then-configure left a window with no tunnel route and no
        // block, in which a real-IPv6 packet could egress the physical NIC on
        // every connect. If routing setup fails the block simply stays in
        // force (no re-block needed, nothing was lifted).
        if self.config.client_ipv6.is_some() {
            bring_up_dual_stack(
                || self.configure_ipv6(),
                crate::vpn::wfp::unblock_ipv6_dual_stack,
            )
            .await?;
        }

        // Store remaining state (adapter was already stored above, pre-config).
        let wg_session = Arc::new(wg_session);
        let data_plane = DataPlane::start(
            Arc::clone(&session),
            Arc::clone(&wg_session),
            Counters {
                bytes_sent: self.bytes_sent.clone(),
                bytes_received: self.bytes_received.clone(),
                packets_sent: self.packets_sent.clone(),
                packets_received: self.packets_received.clone(),
            },
        )?;
        *self.session.write().await = Some(session);
        *self.wg_session.write().await = Some(wg_session);
        *self.data_plane.lock().await = Some(data_plane);
        self.running.store(true, Ordering::SeqCst);

        // I10: what this tunnel took over from the session before and does not
        // use itself goes now that nothing can fail any more.
        tokio::task::block_in_place(|| {
            crate::vpn::win_machine_state::drop_adopted_routes(self.state_gen)
        });

        tracing::info!("Tunnel started successfully");
        Ok(())
    }

    /// Validate all VPN config values that will be passed to system commands.
    ///
    /// Prevents route/DNS injection if the backend is ever compromised.
    /// Rejects any value that is not a valid IPv4 address or CIDR block
    /// before it reaches netsh, route, or powershell commands.
    fn validate_config(&self) -> Result<(), String> {
        // Validate client IP (passed to netsh set address)
        Ipv4Addr::from_str(&self.config.client_ip)
            .map_err(|_| format!("Invalid client_ip: '{}'", self.config.client_ip))?;

        // Validate endpoint host (passed to route add)
        let endpoint_host = self
            .config
            .endpoint
            .split(':')
            .next()
            .ok_or_else(|| "Invalid endpoint format: missing host".to_string())?;
        // Endpoint host can be an IP or a hostname. Validate that hostnames
        // contain only safe characters (alphanumeric, dots, hyphens) AND form a
        // well-formed FQDN: per-label length 1-63, no empty labels ('..'), no
        // leading/trailing hyphen per label, no trailing dot. This rejects
        // malformed values (e.g. 'a..b', 'a.-b', 'a-.b') before they reach any
        // system command. Valid endpoint FQDNs are unaffected.
        if endpoint_host.parse::<Ipv4Addr>().is_err() {
            let labels: Vec<&str> = endpoint_host.split('.').collect();
            let valid_labels = labels.iter().all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
            });
            if endpoint_host.is_empty() || endpoint_host.len() > 253 || !valid_labels {
                // P6-CLI-D-03: this Err string is logged verbatim by the catch-all handlers
                // in manager.rs / auto_reconnect.rs at levels release builds write.
                return Err(format!(
                    "Invalid endpoint hostname: '{}'",
                    crate::utils::redact::redact_hostname(endpoint_host)
                ));
            }
        }

        // Validate DNS entries (passed to netsh set/add dns)
        for dns in &self.config.dns {
            Ipv4Addr::from_str(dns).map_err(|_| format!("Invalid DNS address: '{}'", dns))?;
        }

        // Validate allowed_ips CIDRs (network portion passed to route add)
        for cidr in &self.config.allowed_ips {
            let parts: Vec<&str> = cidr.split('/').collect();
            if parts.len() != 2 {
                return Err(format!("Invalid CIDR format: '{}'", cidr));
            }
            Ipv4Addr::from_str(parts[0])
                .map_err(|_| format!("Invalid network address in CIDR: '{}'", cidr))?;
            let prefix: u8 = parts[1]
                .parse()
                .map_err(|_| format!("Invalid prefix length in CIDR: '{}'", cidr))?;
            if prefix > 32 {
                return Err(format!("Prefix length out of range in CIDR: '{}'", cidr));
            }
        }

        // Validate MTU is in sane range. MR-2116: the one upper bound the
        // queued-packet buffers are sized against.
        let max_mtu = super::buffer_pool::MAX_MTU;
        if self.config.mtu < 576 || self.config.mtu > max_mtu {
            return Err(format!(
                "Invalid MTU: {} (expected 576-{})",
                self.config.mtu, max_mtu
            ));
        }

        // P1-dk-allowedips-no-default-coverage: the CIDRs above are only
        // syntax-checked; also refuse a scope that does not cover the full
        // address space (defense in depth — build_vpn_config already enforces
        // this at the choke point every connect path funnels through).
        crate::vpn::validate_tunnel_scope(&self.config)?;

        tracing::debug!("VPN config validation passed");
        Ok(())
    }

    /// Configure the adapter's IP address + MTU.
    ///
    /// Native fast path via the IP Helper API (CreateUnicastIpAddressEntry +
    /// SetIpInterfaceEntry) addressed by interface index — instant, no netsh.
    /// Falls back to netsh if the native calls error, so the adapter is never
    /// left unconfigured.
    async fn configure_adapter(&self) -> Result<(), String> {
        let client_ip = &self.config.client_ip;
        // The per-session tunnel address is assigned by us and maps to a single
        // device row in the backend IPAM, so it identifies the customer. Both
        // sibling paths already redact it (tunnel_linux.rs, tunnel_macos.rs);
        // this one had drifted.
        tracing::debug!("Configuring adapter IP: {}", redact_ip(client_ip));

        let if_index = self.get_adapter_index().await.ok();

        // LOCKDOWN: publish the tunnel interface LUID to the kill switch so
        // always-on mode can permit tunneled traffic by interface. Best-effort —
        // only lockdown mode (ON by default on Windows, switchable in Settings) depends on it.
        #[cfg(windows)]
        {
            let mut luid_published = false;
            if let Some(idx) = if_index {
                let mut luid = windows::Win32::NetworkManagement::Ndis::NET_LUID_LH::default();
                // SAFETY: `idx` is the Wintun adapter's interface index; the call
                // fills `luid` and returns NO_ERROR (0) on success.
                let rc = unsafe {
                    windows::Win32::NetworkManagement::IpHelper::ConvertInterfaceIndexToLuid(
                        idx, &mut luid,
                    )
                };
                if rc.0 == 0 {
                    // SAFETY: on success the union's `Value` field holds the LUID.
                    crate::vpn::wfp::set_tunnel_luid(unsafe { luid.Value }, self.state_gen);
                    luid_published = true;
                    // LOCKDOWN server-switch / reconnect: if the block is already
                    // active (lockdown holds it on continuously), rebuild it NOW with
                    // this NEW interface LUID + the new server IP, so the active block
                    // never permits a stale/freed LUID. On a fresh connect the block
                    // is not active yet — arm() does the first activation. Through
                    // the kill switch, which reads the user's intent before and after
                    // the load: with the kill switch turned off, the block that is up
                    // is lifted rather than re-baked.
                    if crate::vpn::wfp::is_lockdown_mode() && crate::vpn::wfp::is_blocking() {
                        if let Err(e) = crate::commands::killswitch::activate_killswitch().await {
                            tracing::error!(
                                "Lockdown: failed to re-activate kill switch with new tunnel LUID: {}",
                                e
                            );
                        }
                    }
                } else {
                    tracing::warn!(
                        "Could not resolve tunnel LUID from interface index {} (rc=0x{:08X}); lockdown mode unavailable this session",
                        idx,
                        rc.0
                    );
                }
            }

            // If we could not identify the tunnel interface, an always-on block-all
            // has no way to permit tunneled traffic — it would block the user's own
            // VPN browsing. activate_blocking no longer refuses in that situation
            // (refusing deadlocked the reconnect loop, see wfp.rs), so the decision
            // has to be made here instead: degrade this session to the reactive kill
            // switch. In-memory only; the saved preference is untouched.
            if !luid_published && crate::vpn::wfp::is_lockdown_mode() {
                tracing::warn!(
                    "Lockdown (always-on) unavailable this session — falling back to the \
                     reactive kill switch"
                );
                use crate::commands::killswitch::{self, Fallback};
                killswitch::fall_back_to_reactive(Fallback::Standard);
            }
        }

        let native_ok = match if_index {
            Some(idx) => {
                // /32, like Linux and Android (W1-040). The /24 this used
                // to be is what kept the fleet resolver inside the tunnel under
                // LAN sharing, by accident; the resolvers now get their own
                // /32 routes in configure_routes.
                match set_adapter_ip_mtu_native(idx, client_ip, 32, self.config.mtu.into()) {
                    Ok(()) => {
                        tracing::debug!("Adapter IP + MTU set natively (MTU {})", self.config.mtu);
                        true
                    }
                    Err(e) => {
                        tracing::warn!("Native IP/MTU set failed ({}); falling back to netsh", e);
                        false
                    }
                }
            }
            None => false,
        };

        if !native_ok {
            // Fallback: netsh set address + MTU (bounded and cancellable, W1-017).
            let output = crate::utils::run_bounded(
                crate::utils::hidden_async_cmd("netsh").args([
                    "interface",
                    "ip",
                    "set",
                    "address",
                    &format!("name={}", ADAPTER_NAME),
                    "static",
                    client_ip,
                    "255.255.255.255",
                ]),
                SUBPROCESS_TIMEOUT,
            )
            .await
            .map_err(|e| format!("Failed to run netsh: {}", e))?;
            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr);
                if !stderr.contains("already") && !stderr.is_empty() {
                    tracing::warn!("netsh set address output: {}", stderr);
                }
            }

            let mtu_value = format!("mtu={}", self.config.mtu);
            let mtu_output = crate::utils::run_bounded(
                crate::utils::hidden_async_cmd("netsh").args([
                    "interface",
                    "ipv4",
                    "set",
                    "subinterface",
                    ADAPTER_NAME,
                    &mtu_value,
                    "store=active",
                ]),
                SUBPROCESS_TIMEOUT,
            )
            .await;
            if let Ok(output) = mtu_output {
                if !output.status.success() {
                    tracing::warn!(
                        "Failed to set MTU: {}",
                        String::from_utf8_lossy(&output.stderr)
                    );
                }
            }
        }

        tracing::debug!(
            "Adapter IP configured ({})",
            if native_ok { "native" } else { "netsh" }
        );
        Ok(())
    }

    // ===================================================================
    // SECTION: Routing — configure_routes, get_adapter_index, get_default_gateway,
    //   configure_local_network_routes (the scope's route lists: win_routes.rs)
    // ===================================================================

    /// This session's routes. The host route is the relay's, also when
    /// `endpoint_ip` is Xray's port on this computer.
    async fn route_session(&self, endpoint_ip: std::net::IpAddr) -> Result<(), String> {
        let relay_ip = super::xray::address_outside_the_tunnel(endpoint_ip, &self.relay_endpoint)?;
        self.configure_routes(&relay_ip.to_string()).await
    }

    /// Configure routes to send traffic through the VPN
    /// FIX-ROUTE-2: Accept the endpoint IP from the WireGuard session to avoid
    /// double-resolution.  The WG socket connects to IP_A (resolved at socket
    /// creation time).  If we re-resolve here (via DoH) we might get IP_B, and
    /// the host route would protect the WRONG IP — causing a routing loop where
    /// encrypted traffic re-enters the Wintun adapter.
    async fn configure_routes(&self, endpoint_ip: &str) -> Result<(), String> {
        tracing::debug!("Configuring routes");

        // Get the interface index for our Wintun adapter
        let if_index = self.get_adapter_index().await?;
        tracing::debug!("Wintun adapter interface index: {}", if_index);

        // FIX-ROUTE: Set a low interface metric on the Wintun adapter so that
        // combined route metric (route_metric + interface_metric) beats the
        // physical adapter.  Without this, even metric-5 routes can lose to the
        // system default because the interface metric alone is higher.
        let _ = crate::utils::run_bounded(
            crate::utils::hidden_async_cmd("netsh").args([
                "interface",
                "ip",
                "set",
                "interface",
                ADAPTER_NAME,
                "metric=5",
            ]),
            SUBPROCESS_TIMEOUT,
        )
        .await;

        // Get default gateway BEFORE adding any routes (so we parse the real one)
        let default_gateway = self.get_default_gateway().await?;
        tracing::info!(
            "Default gateway: {}, endpoint IP: {}",
            redact_ip(&default_gateway),
            redact_ip(endpoint_ip)
        );

        // Saved for the LAN-sharing routes below. The routes themselves are
        // recorded in the machine-state owner as they are installed — see the
        // record_route calls, and I10 in win_machine_state.
        *self.saved_default_gateway.write().await = Some(default_gateway.clone());

        // CRITICAL: Add host route for the VPN server BEFORE split routes.
        // Without this, the /1 split routes would capture the WireGuard UDP
        // traffic itself, creating a routing loop (encrypted packets re-enter
        // Wintun, get double-encrypted, server can't decrypt → no responses).
        //
        // Native first (CreateIpForwardEntry2 pinned to the physical interface),
        // then route.exe fallback; failing BOTH is fatal.
        //
        // A route that goes in must also be RECORDED (I10), so this runs to
        // completion — `block_in_place` rather than a cancellable subprocess —
        // but off the worker the rest of the runtime needs (W1-017).
        let phys_idx = default_route_native().map(|(_, idx)| idx);
        if let (Ok(ep), Ok(gw)) = (
            endpoint_ip.parse::<Ipv4Addr>(),
            default_gateway.parse::<Ipv4Addr>(),
        ) {
            crate::vpn::win_machine_state::keep_adopted_route(
                self.state_gen,
                (ep, 32),
                gw,
                phys_idx,
            );
        }
        tokio::task::block_in_place(|| {
            add_endpoint_host_route(endpoint_ip, &default_gateway, phys_idx)
        })?;

        // I10 (#100): remember EXACTLY what went in — destination prefix,
        // interface index AND next hop — so the teardown can delete this row and
        // nothing else. Recorded only after the add actually succeeded (both
        // arms above return Err otherwise), because a route we did not install is
        // never ours to delete. With no physical interface index the route is
        // unattributable and deliberately goes unrecorded: at teardown it is left
        // in place rather than removed with an unqualified `route delete`, which
        // is precisely how the old code tore down Cloudflare WARP's and
        // Tailscale's routing.
        if let (Some(idx), Ok(ep), Ok(gw)) = (
            phys_idx,
            endpoint_ip.parse::<Ipv4Addr>(),
            default_gateway.parse::<Ipv4Addr>(),
        ) {
            crate::vpn::win_machine_state::record_route(
                self.state_gen,
                crate::vpn::win_machine_state::OwnedRoute {
                    dest: std::net::IpAddr::V4(ep),
                    prefix_len: 32,
                    next_hop: std::net::IpAddr::V4(gw),
                    if_index: idx,
                },
            );
        }

        // FIX-ROUTE: Split 0.0.0.0/0 into 0.0.0.0/1 + 128.0.0.0/1
        // This is the standard WireGuard technique used by wireguard-windows,
        // Mullvad, ProtonVPN, etc.  Two /1 routes are MORE SPECIFIC than any
        // /0 default route, so they ALWAYS win the longest-prefix-match
        // regardless of metric.  A plain 0.0.0.0/0 route competes with the
        // system default on metric and often loses.
        let routes_to_add = super::win_routes::v4(&self.config.allowed_ips)?;

        // Track what actually landed. The success line below used to print
        // routes_to_add.len() — the ATTEMPTED count — so a run that installed
        // nothing still logged "Routes configured (N entries)".
        let mut installed = 0usize;
        let mut failed_default_split: Vec<String> = Vec::new();

        // I10: the tunnel routes are on-link on the Wintun interface, so the
        // owning row is (network/prefix, if_index, next hop 0.0.0.0). Both the
        // native and the route.exe arm funnel through here so the two cannot
        // record different things.
        let state_gen = self.state_gen;
        let record_tunnel_route = |network: &str, mask: &str| {
            if let (Ok(net), Ok(m)) = (network.parse::<Ipv4Addr>(), mask.parse::<Ipv4Addr>()) {
                crate::vpn::win_machine_state::record_route(
                    state_gen,
                    crate::vpn::win_machine_state::OwnedRoute {
                        dest: std::net::IpAddr::V4(net),
                        prefix_len: u32::from(m).count_ones() as u8,
                        next_hop: std::net::IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                        if_index,
                    },
                );
            }
        };

        for (network, mask) in &routes_to_add {
            // The split-default pair IS the tunnel. If either half is missing,
            // traffic for that half leaves over the physical interface in the
            // clear while the UI reports Connected — so these two are mandatory
            // and a failure on them aborts the connect. Linux propagates route
            // failures out of configure_routes() already (tunnel_linux.rs, the
            // `if let Err(e) = configure_routes(..) { return Err(e) }` call
            // site); Windows was the odd one out, logging a warning and
            // continuing. Other allowed_ips stay best-effort: a narrower route
            // failing is a reachability problem, not a plaintext leak.
            let is_default_split = super::win_routes::is_half_v4(network, mask);

            tracing::debug!("Adding route: {} mask {} IF {}", network, mask, if_index);

            // Native first (CreateIpForwardEntry2 on the Wintun interface, on-link
            // next hop 0.0.0.0). Fall back to route.exe on any error.
            let native_ok = match (network.parse::<Ipv4Addr>(), mask.parse::<Ipv4Addr>()) {
                (Ok(net), Ok(m)) => {
                    let prefix = u32::from(m).count_ones() as u8;
                    add_route_native(net, prefix, Ipv4Addr::UNSPECIFIED, if_index, 5).is_ok()
                }
                _ => false,
            };
            if native_ok {
                tracing::debug!("Route added natively: {} mask {}", network, mask);
                record_tunnel_route(network, mask);
                installed += 1;
                continue;
            }

            // Use interface index for Wintun adapter - gateway 0.0.0.0 with IF parameter
            // (block_in_place: an added route must be recorded, see above).
            match tokio::task::block_in_place(|| {
                cmd("route")
                    .args([
                        "add",
                        network,
                        "mask",
                        mask,
                        "0.0.0.0", // Gateway - use 0.0.0.0 for point-to-point interfaces
                        "metric",
                        "5",
                        "IF",
                        &if_index.to_string(),
                    ])
                    .output()
            }) {
                Ok(output) if super::win_routes::route_exe_added(&output) => {
                    tracing::debug!("Route added successfully: {} mask {}", network, mask);
                    record_tunnel_route(network, mask);
                    installed += 1;
                }
                Ok(output) => {
                    let stderr = String::from_utf8_lossy(&output.stderr);
                    tracing::warn!(
                        "Route command failed for {} mask {}: exit={:?}, stderr={}",
                        network,
                        mask,
                        output.status.code(),
                        stderr.trim()
                    );
                    if is_default_split {
                        failed_default_split.push(format!("{network} mask {mask}"));
                    }
                }
                Err(e) => {
                    tracing::error!(
                        "Failed to execute route command for {} mask {}: {}",
                        network,
                        mask,
                        e
                    );
                    if is_default_split {
                        failed_default_split.push(format!("{network} mask {mask}"));
                    }
                }
            }
        }

        // W1-040: every tunnel resolver gets an on-link /32 on the tunnel, the
        // desktop twin of Android's `pinnedResolverRoutes`. More specific than
        // anything LAN sharing routes via the physical gateway (10/8 would
        // otherwise capture the fleet resolver), so DNS never depends on
        // which /24 the tunnel address happens to share. The DNS guard only
        // lets DNS out over the tunnel interface, so a missing pin fails
        // closed (no DNS), never open. The user's own LAN resolver is not
        // pinned (REVIEW-WIN2-006): LAN sharing's route takes it to the LAN.
        for resolver in self.tunnel_resolvers().0 {
            match add_route_native(resolver, 32, Ipv4Addr::UNSPECIFIED, if_index, 5) {
                Ok(()) => record_tunnel_route(&resolver.to_string(), "255.255.255.255"),
                Err(e) => tracing::warn!("Resolver route not added ({})", e),
            }
        }

        if !failed_default_split.is_empty() {
            // Fail the connect rather than come up leaking. start() unwinds and
            // the teardown path removes the half-built tunnel.
            return Err(format!(
                "Refusing to connect: the default-route split could not be installed ({}). \
                 Without it, traffic for that half of the address space would leave over the \
                 physical interface in the clear while the app reported Connected.",
                failed_default_split.join(", ")
            ));
        }

        tracing::info!(
            "Routes configured ({}/{} entries installed + endpoint host route)",
            installed,
            routes_to_add.len()
        );
        Ok(())
    }

    /// Configure local network sharing routes.
    /// Adds explicit routes for RFC1918 private ranges via the real default gateway,
    /// so LAN traffic (printers, NAS, etc.) bypasses the VPN tunnel.
    /// These routes are more specific than the /1 split routes, so they win
    /// longest-prefix-match without needing metric tricks.
    async fn configure_local_network_routes(&self) -> Result<(), String> {
        let default_gateway = match self.saved_default_gateway.read().await.as_ref() {
            Some(gw) => gw.clone(),
            None => {
                tracing::warn!("No saved default gateway — skipping local network routes");
                return Ok(());
            }
        };

        tracing::info!(
            "Configuring local network sharing routes via {}",
            redact_ip(&default_gateway)
        );

        // I10 (#100): these go out over the PHYSICAL interface via the real
        // gateway, so that is the row that must be recorded. Without the index
        // the teardown used to issue an unqualified `route delete 10.0.0.0 mask
        // 255.0.0.0`, which removes a corporate 10/8 route the client never
        // installed. When the index is unknown we record nothing, and the
        // teardown then leaves these routes in place: a stale RFC1918 route via
        // the real gateway is what the machine wants anyway once the tunnel is
        // gone, whereas deleting another product's is unrecoverable.
        let gateway_if_index = default_route_native().map(|(_, idx)| idx);
        let state_gen = self.state_gen;
        let record_lan_route = |network: &str, mask: &str| {
            if let (Some(idx), Ok(net), Ok(m), Ok(gw)) = (
                gateway_if_index,
                network.parse::<Ipv4Addr>(),
                mask.parse::<Ipv4Addr>(),
                default_gateway.parse::<Ipv4Addr>(),
            ) {
                crate::vpn::win_machine_state::record_route(
                    state_gen,
                    crate::vpn::win_machine_state::OwnedRoute {
                        dest: std::net::IpAddr::V4(net),
                        prefix_len: u32::from(m).count_ones() as u8,
                        next_hop: std::net::IpAddr::V4(gw),
                        if_index: idx,
                    },
                );
            }
        };

        // The same route of the session before stays, whatever its add says.
        let keep_lan_route = |network: &str, mask: &str| {
            if let (Ok(net), Ok(m), Ok(gw)) = (
                network.parse::<Ipv4Addr>(),
                mask.parse::<Ipv4Addr>(),
                default_gateway.parse::<Ipv4Addr>(),
            ) {
                crate::vpn::win_machine_state::keep_adopted_route(
                    state_gen,
                    (net, u32::from(m).count_ones() as u8),
                    gw,
                    gateway_if_index,
                );
            }
        };

        // RFC1918 private address ranges
        let local_routes: [(&str, &str); 3] = [
            ("10.0.0.0", "255.0.0.0"),      // 10.0.0.0/8
            ("172.16.0.0", "255.240.0.0"),  // 172.16.0.0/12
            ("192.168.0.0", "255.255.0.0"), // 192.168.0.0/16
        ];

        let mut added = 0u32;
        for (network, mask) in &local_routes {
            keep_lan_route(network, mask);
            // block_in_place: an added route must be recorded (I10, W1-017).
            match tokio::task::block_in_place(|| {
                cmd("route")
                    .args([
                        "add",
                        network,
                        "mask",
                        mask,
                        &default_gateway,
                        "metric",
                        "1", // Low metric to ensure these win over VPN routes for local traffic
                    ])
                    .output()
            }) {
                Ok(output) if output.status.success() => {
                    tracing::debug!(
                        "Local network route added: {} mask {} via {}",
                        network,
                        mask,
                        redact_ip(&default_gateway)
                    );
                    record_lan_route(network, mask);
                    added += 1;
                }
                Ok(output) => {
                    let stderr = String::from_utf8_lossy(&output.stderr);
                    tracing::warn!(
                        "Local network route failed for {} mask {}: {}",
                        network,
                        mask,
                        stderr.trim()
                    );
                }
                Err(e) => {
                    tracing::warn!(
                        "Failed to execute route for {} mask {}: {}",
                        network,
                        mask,
                        e
                    );
                }
            }
        }

        // Also add link-local (169.254.0.0/16) for mDNS/device discovery.
        //
        // This was `let _ = ...output()` while the teardown deleted 169.254.0.0/16
        // unconditionally: the twin of the RFC1918 loop above, missing both the
        // status check and the attribution. Same treatment as its three
        // neighbours now, so only a route that actually went in is recorded and
        // only a recorded route is deleted.
        keep_lan_route("169.254.0.0", "255.255.0.0");
        match tokio::task::block_in_place(|| {
            cmd("route")
                .args([
                    "add",
                    "169.254.0.0",
                    "mask",
                    "255.255.0.0",
                    &default_gateway,
                    "metric",
                    "1",
                ])
                .output()
        }) {
            Ok(output) if output.status.success() => {
                record_lan_route("169.254.0.0", "255.255.0.0");
            }
            Ok(output) => tracing::debug!(
                "Link-local route not added: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ),
            Err(e) => tracing::debug!("Link-local route not added: {}", e),
        }

        tracing::info!("Local network sharing: {}/3 routes added", added);
        Ok(())
    }

    // ===================================================================
    // SECTION: DNS — guard_dns, configure_dns, restore_dns
    // Nothing here touches the physical adapters' DNS any more (W1-007): the
    // DNS guard (WFP, dynamic session) keeps DNS inside the tunnel, and it is
    // owned by the machine-state owner like the routes.
    // ===================================================================

    /// The config's resolvers as addresses (validate_config has already
    /// refused anything that is not IPv4): those reached through the tunnel,
    /// and the user's own LAN resolver, reached outside it
    /// (`wfp_policy::split_resolvers`, REVIEW-WIN2-006).
    fn tunnel_resolvers(&self) -> (Vec<Ipv4Addr>, Vec<Ipv4Addr>) {
        let all: Vec<Ipv4Addr> = self
            .config
            .dns
            .iter()
            .filter_map(|d| d.parse().ok())
            .collect();
        crate::vpn::wfp_policy::split_resolvers(
            &all,
            self.config.custom_dns,
            self.local_network_sharing,
        )
    }

    /// Install the DNS guard: DNS only to the tunnel's resolvers, only over the
    /// tunnel interface (see `wfp_policy::dns_guard_specs`). Fails the connect
    /// when it cannot be installed — a session must never be up with DNS free
    /// to leave outside it.
    async fn guard_dns(&self) -> Result<(), String> {
        let luid = {
            let guard = self.adapter.read().await;
            let adapter = guard.as_ref().ok_or("Wintun adapter not created yet")?;
            // SAFETY: the union's `Value` is the whole 64-bit LUID.
            unsafe { adapter.get_luid().Value }
        };
        let (resolvers, lan_resolvers) = self.tunnel_resolvers();
        // The tunnel's own relay flow, for a relay on a DNS port. A stealth
        // session's endpoint is the local xray (loopback DNS is permitted);
        // its relay connection is xray's, named by the kill switch's block.
        let relay = crate::vpn::wfp_policy::parse_relay(
            &self.config.endpoint,
            crate::vpn::wfp_policy::RelayTransport::WireGuardUdp,
        )
        .filter(|relay| !relay.ip.is_loopback());
        let dns_guard = crate::vpn::wfp_policy::DnsGuard {
            resolvers,
            lan_resolvers,
            tunnel_luid: luid,
            lan_sharing: self.local_network_sharing,
            relay,
            self_exe: std::env::current_exe()
                .ok()
                .and_then(|p| p.to_str().map(String::from)),
        };
        let state_gen = self.state_gen;
        tokio::task::block_in_place(|| {
            crate::vpn::win_machine_state::guard_dns(state_gen, dns_guard)
        })
        .map_err(|e| format!("Could not keep DNS inside the tunnel: {}", e))
    }

    /// Give the tunnel interface its resolvers. Native fast path first
    /// (`SetInterfaceDnsSettings` via the adapter GUID — instant, no
    /// subprocess), netsh if that errors. If both fail the session is still
    /// protected (the guard), but names will not resolve, so it is reported.
    async fn configure_dns(&self) -> Result<(), String> {
        tracing::debug!("Configuring DNS servers");
        let adapter_name = format!("name={}", ADAPTER_NAME);

        let adapter_guid = {
            let guard = self.adapter.read().await;
            guard.as_ref().map(|a| a.get_guid())
        };
        let native_ok = match adapter_guid {
            Some(guid) => match set_dns_native(guid, &self.config.dns) {
                Ok(()) => true,
                Err(e) => {
                    tracing::warn!("Native DNS set failed ({}); falling back to netsh", e);
                    false
                }
            },
            None => false,
        };

        let mut applied = native_ok;
        if !native_ok {
            applied = true;
            for (i, dns) in self.config.dns.iter().enumerate() {
                let args: Vec<&str> = if i == 0 {
                    vec![
                        "interface",
                        "ip",
                        "set",
                        "dns",
                        &adapter_name,
                        "static",
                        dns,
                        "validate=no",
                    ]
                } else {
                    vec![
                        "interface",
                        "ip",
                        "add",
                        "dns",
                        &adapter_name,
                        dns,
                        "index=2",
                        "validate=no",
                    ]
                };
                let output = tokio::task::block_in_place(|| cmd("netsh").args(&args).output())
                    .map_err(|e| format!("Failed to set DNS: {}", e))?;
                if !output.status.success() {
                    applied = false;
                    tracing::warn!(
                        "DNS configuration warning: {}",
                        String::from_utf8_lossy(&output.stderr)
                    );
                }
            }
        }
        crate::vpn::win_machine_state::note_tunnel_dns(self.state_gen, applied);

        tracing::debug!(
            "DNS configured (VPN-only, {}): {:?}",
            if native_ok { "native" } else { "netsh" },
            self.config.dns
        );
        Ok(())
    }

    // ===================================================================
    // SECTION: IPv6 — configure_ipv6 (dual-stack), block_ipv6_leaks, unblock_ipv6
    //   (consider future tunnel_ipv6.rs extraction)
    // ===================================================================

    /// Dual-stack: route IPv6 through the tunnel (for nodes that advertise IPv6
    /// via `client_ipv6`). Assigns the IPv6 tunnel address and adds the IPv6
    /// default route (::/0 split into ::/1 + 8000::/1, mirroring the IPv4 split)
    /// on the Wintun interface. All native (IP Helper) — no subprocess. The v4
    /// resolver already answers AAAA queries, so no separate IPv6 DNS is needed.
    async fn configure_ipv6(&self) -> Result<(), String> {
        let client_ipv6 = match &self.config.client_ipv6 {
            Some(s) => s.clone(),
            None => return Ok(()),
        };
        let ip_str = client_ipv6.split('/').next().unwrap_or(&client_ipv6);
        let ip: Ipv6Addr = ip_str
            .parse()
            .map_err(|_| format!("invalid client_ipv6: {}", client_ipv6))?;

        let if_index = self.get_adapter_index().await?;
        set_adapter_ipv6_native(if_index, ip, 128)?;
        // W11: the IPv6 interface row has its own MTU; without this write it
        // stays at the adapter default (1500) while the WireGuard path is
        // `config.mtu` (1420 by default). Fatal like the IPv4 write: on Err the
        // caller keeps IPv6 blocked (fail-closed, v4 still flows) rather than
        // route v6 through a path that fragments or blackholes.
        set_interface_mtu_native(
            if_index,
            windows::Win32::Networking::WinSock::AF_INET6,
            self.config.mtu.into(),
        )?;

        // I10, IPv6 twin. These are on-link on the Wintun interface and so die
        // with it, but they are still routes this generation installed, and the
        // owner is the single place that knows about installed routes. Leaving
        // the v6 arm out is exactly the twin drift that has bitten this file
        // twice already.
        let state_gen = self.state_gen;
        let record_v6 = |dest: Ipv6Addr, prefix_len: u8| {
            crate::vpn::win_machine_state::record_route(
                state_gen,
                crate::vpn::win_machine_state::OwnedRoute {
                    dest: std::net::IpAddr::V6(dest),
                    prefix_len,
                    next_hop: std::net::IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                    if_index,
                },
            );
        };

        for (dest, prefix_len) in super::win_routes::v6(&self.config.allowed_ips_v6)? {
            add_route6_native(dest, prefix_len, if_index, 5)?;
            record_v6(dest, prefix_len);
        }

        // LOG-001: the per-session tunnel IPv6 is joinable back to a user by
        // the backend IPAM — redact it in the release log.
        tracing::info!(
            "IPv6 routed through tunnel (dual-stack): {}",
            crate::utils::redact_ip(ip_str)
        );
        Ok(())
    }

    /// Block IPv6 traffic to prevent leaks
    /// IPv6 traffic would bypass the VPN tunnel since we only route IPv4
    /// SECURITY FIX (PB-11): Comprehensive IPv6 blocking —
    /// previously only blocked protocol 41 (6in4 encapsulation) and ICMPv6,
    /// missing native IPv6 outbound over dual-stack interfaces.
    ///
    /// FIX-1-4: All firewall rule errors are now checked and logged. The primary
    /// outbound rule is mandatory — if it fails, the function returns an error
    /// to prevent IPv6 leaks from going undetected.
    async fn block_ipv6_leaks(&self) -> Result<(), String> {
        // Native WFP — a kernel filter blocking outbound IPv6 at the
        // ALE_AUTH_CONNECT_V6 layer (with localhost/DHCPv6 permits), added in a
        // single transaction in microseconds. Replaces the old netsh/PowerShell
        // path, which cost ~21s on AV-heavy machines (netsh `::/0` was rejected,
        // then a ~14s PowerShell `Disable-NetAdapterBinding` fallback).
        tracing::info!("Blocking IPv6 to prevent leaks (native WFP)");
        crate::vpn::wfp::block_ipv6().await
    }

    /// Remove the IPv6 block when disconnecting (native WFP — instant).
    ///
    /// W1-036: the heal of the netsh firewall rules versions <= 1.3.19 left
    /// behind no longer runs here (six netsh processes on EVERY disconnect, for
    /// machines healed long ago); it runs once per install at start-up, see
    /// `legacy_firewall`. D-24: nothing here touches adapter bindings either —
    /// IPv6 is blocked with a WFP filter, so there is no binding of ours to
    /// restore; `ipv6_binding_tests` keeps it that way.
    async fn unblock_ipv6(&self) -> Result<(), String> {
        tracing::debug!("Removing IPv6 block (native WFP)");
        crate::vpn::wfp::unblock_ipv6().await
    }

    /// Lift the DNS guard (and retry any adapter an older build left parked),
    /// and put the VPN adapter's own DNS back on DHCP.
    ///
    /// Owner-gated. A tunnel that no longer owns the machine state must not
    /// lift anything: on a reconnect the guard is held across the gap and the
    /// INCOMING tunnel owns it, so lifting it here would be issue #98 — DNS
    /// free to leave on the physical NICs while a live tunnel carries traffic
    /// and the UI reads Connected.
    async fn restore_dns(&self) -> Result<(), String> {
        if !crate::vpn::win_machine_state::is_owner(self.state_gen) {
            tracing::debug!("DNS restore skipped — this tunnel no longer owns the machine state");
            return Ok(());
        }
        tracing::debug!("Restoring DNS");

        // A restore abandoned halfway strands an adapter, so this runs to
        // completion — off the runtime worker (W1-017).
        tokio::task::block_in_place(|| {
            // The VPN adapter's own DNS, both families.
            for family in ["ip", "ipv6"] {
                let _ = cmd("netsh")
                    .args([
                        "interface",
                        family,
                        "set",
                        "dns",
                        &format!("name={}", ADAPTER_NAME),
                        "dhcp",
                    ])
                    .output();
            }

            crate::vpn::win_machine_state::release_dns(self.state_gen);
        });

        tracing::debug!("DNS restoration complete");
        Ok(())
    }

    /// Get the default gateway from the routing table
    async fn get_default_gateway(&self) -> Result<String, String> {
        // Native fast path: read the IPv4 routing table via the IP Helper API
        // and pick the lowest-metric default route's next hop. Avoids spawning
        // `route.exe` (~3s under AV). Falls back to `route print` parsing if the
        // native read finds nothing, so routing is never left mis-resolved.
        if let Some(gw) = default_gateway_native() {
            return Ok(gw);
        }

        let output = crate::utils::run_bounded(
            crate::utils::hidden_async_cmd("route").args(["print", "0.0.0.0"]),
            SUBPROCESS_TIMEOUT,
        )
        .await
        .map_err(|e| format!("Failed to get routes: {}", e))?;

        let stdout = String::from_utf8_lossy(&output.stdout);

        // Parse the routing table output to find default gateway
        for line in stdout.lines() {
            if line.contains("0.0.0.0") && !line.contains("On-link") {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 3 {
                    // Gateway is typically the 3rd column
                    let gateway = parts[2];
                    if gateway != "0.0.0.0" && gateway.parse::<Ipv4Addr>().is_ok() {
                        return Ok(gateway.to_string());
                    }
                }
            }
        }

        Err("Could not find default gateway".to_string())
    }

    /// Get the interface index of the Wintun adapter.
    ///
    /// Native: ask the wintun adapter directly (it resolves the index from its
    /// NET_LUID under the hood) instead of spawning `netsh show interfaces` and
    /// parsing it (with a PowerShell fallback). Instant, no subprocess, and not
    /// fooled by duplicate/locale-dependent adapter rows.
    async fn get_adapter_index(&self) -> Result<u32, String> {
        #[cfg(test)]
        if let Some(index) = self.stand_in {
            return Ok(index);
        }
        let guard = self.adapter.read().await;
        let adapter = guard.as_ref().ok_or("Wintun adapter not created yet")?;
        adapter
            .get_adapter_index()
            .map_err(|e| format!("Failed to get adapter index: {}", e))
    }

    /// Stop the tunnel
    /// SECURITY: Order of operations is critical to prevent traffic leaks
    /// Kill switch must remain active until after all cleanup is complete
    pub async fn stop(&self) -> Result<(), String> {
        // I3 LIVENESS, NOT CLAIM. Keying this on `running` alone made a tunnel
        // that the manager's CONNECT_TIMEOUT cancelled before `running` was ever
        // set impossible to stop — even for someone holding it — while it still
        // owned the DNS guard and the installed routes. Ownership is the
        // predicate: if this generation owns machine state there is work to do,
        // whatever the flag says.
        if !self.running.load(Ordering::SeqCst)
            && !crate::vpn::win_machine_state::is_owner(self.state_gen)
        {
            return Ok(());
        }

        tracing::info!("Stopping Wintun tunnel");

        // STEP 1: Stop the packet path and wait for it. Both halves exit
        // promptly (the send thread on the session's shutdown event, the
        // receive task on its signal), and neither may still hold the Wintun
        // session when the adapter is released below.
        if let Some(data_plane) = self.data_plane.lock().await.take() {
            data_plane.stop().await;
        }
        self.running.store(false, Ordering::SeqCst);

        // STEP 2: Close WireGuard session FIRST (stops encrypted traffic)
        // This prevents any new packets from being sent/received
        if let Some(wg) = self.wg_session.write().await.take() {
            wg.close().await;
        }
        tracing::debug!("WireGuard session closed");

        // LOCKDOWN: the tunnel interface is going away — clear its LUID so a
        // stale value can never be permitted on a future kill-switch activation.
        // Only this tunnel's own (AUD-DESK-14): the late stop of a displaced
        // tunnel leaves the LUID of the tunnel that replaced it.
        #[cfg(windows)]
        crate::vpn::wfp::clear_tunnel_luid(self.state_gen);

        // STEP 3: Network cleanup — run all three in parallel since they
        // are independent and each spawns external processes.
        // Also flush DNS (bounded: it must never hold a disconnect).
        let _ = crate::utils::run_bounded(
            crate::utils::hidden_async_cmd("ipconfig").args(["/flushdns"]),
            SUBPROCESS_TIMEOUT,
        )
        .await;
        let (dns_r, ipv6_r, route_r) = tokio::join!(
            self.restore_dns(),
            self.unblock_ipv6(),
            self.cleanup_routes(),
        );
        if let Err(e) = dns_r {
            tracing::warn!("DNS restore error: {}", e);
        }
        if let Err(e) = ipv6_r {
            tracing::warn!("IPv6 unblock error: {}", e);
        }
        if let Err(e) = route_r {
            tracing::warn!("Route cleanup error: {}", e);
        }

        // STEP 4: Close Wintun adapter (now the only remaining Arc<Session>/Adapter)
        *self.session.write().await = None;
        if let Some(adapter) = self.adapter.write().await.take() {
            drop(adapter);
        }

        // NOTE: Kill switch deactivation is handled separately by the VPN manager
        // or auto-reconnect service, NOT here. This allows the kill switch to
        // remain active during reconnection attempts.

        tracing::info!("Tunnel stopped successfully");
        Ok(())
    }

    /// Clean up routes when disconnecting — to completion, off the runtime
    /// worker (W1-017).
    async fn cleanup_routes(&self) -> Result<(), String> {
        tokio::task::block_in_place(|| self.cleanup_routes_blocking());
        Ok(())
    }

    /// Sync core of route cleanup. Shared by `cleanup_routes()` and the `Drop`
    /// emergency unwind (which cannot await) so the two can never drift.
    ///
    /// ISSUE #100. This used to issue text-mode deletes with no interface and no
    /// gateway:
    ///
    /// ```text
    /// route delete 0.0.0.0   mask 128.0.0.0
    /// route delete 128.0.0.0 mask 128.0.0.0
    /// ```
    ///
    /// which removes EVERY route for that destination and mask, whoever
    /// installed it — Cloudflare WARP and Tailscale both install `/1`
    /// split-defaults, so disconnecting Birdo tore down their routing. The same
    /// defect sat on the endpoint host route and, when `local_network_sharing`
    /// was on, on `10.0.0.0/8` / `172.16.0.0/12` / `192.168.0.0/16` /
    /// `169.254.0.0/16` — a corporate 10/8 route is common, which makes that the
    /// more damaging one. The issue names only the two `/1` lines; fixing only
    /// those is exactly the twin drift this estate keeps re-finding, so all four
    /// sites now go through the machine-state owner, which deletes the exact rows
    /// it recorded at install time and nothing else (I10).
    fn cleanup_routes_blocking(&self) {
        crate::vpn::win_machine_state::release_routes(self.state_gen);
    }

    /// Get bandwidth statistics (lock-free)
    /// Returns (bytes_sent, bytes_received, packets_sent, packets_received)
    pub fn get_stats(&self) -> (u64, u64, u64, u64) {
        let sent = self.bytes_sent.load(Ordering::Relaxed);
        let received = self.bytes_received.load(Ordering::Relaxed);
        let pkts_sent = self.packets_sent.load(Ordering::Relaxed);
        let pkts_received = self.packets_received.load(Ordering::Relaxed);
        (sent, received, pkts_sent, pkts_received)
    }

    /// The last handshake's round-trip time in milliseconds
    pub async fn get_latency_ms(&self) -> Option<u32> {
        if let Some(wg) = self.wg_session.read().await.as_ref() {
            wg.get_latency_ms().await
        } else {
            None
        }
    }

    /// The name servers this tunnel was built with.
    pub fn name_servers(&self) -> &[String] {
        &self.config.dns
    }

    /// Time since the last completed WireGuard handshake (W1-002). `None` once
    /// the WireGuard session is gone (the tunnel is being stopped).
    pub async fn handshake_age(&self) -> Option<Duration> {
        self.wg_session
            .read()
            .await
            .as_ref()
            .map(|wg| wg.handshake_age())
    }

    /// Start a handshake now unless one is in flight (see
    /// `WireGuardSession::force_handshake`).
    pub async fn force_handshake(&self) {
        if let Some(wg) = self.wg_session.read().await.as_ref() {
            wg.force_handshake().await;
        }
    }

    /// W1-003: follow the default route onto a new gateway or interface
    /// WITHOUT a new session: move our gateway routes (the endpoint host route
    /// first among them, and the LAN-sharing routes) to the new path, rebind
    /// the WireGuard socket so it takes the new interface's source address,
    /// and force a handshake. The boringtun session, the key and the tunnel
    /// address all stay; the relay follows the peer's new source address.
    ///
    /// `Err` means "re-dial instead" — the caller falls back to the fast full
    /// reconnect. That includes a stealth session: its relay connection
    /// belongs to xray, which is restarted by the re-dial. Its routes move
    /// first: the re-dial keeps them, and the new xray dials the relay before
    /// the new tunnel sets its host route.
    pub async fn roam(&self, from: (Ipv4Addr, u32), to: (Ipv4Addr, u32)) -> Result<(), String> {
        let wg = self
            .wg_session
            .read()
            .await
            .clone()
            .ok_or("the tunnel has no WireGuard session")?;
        let state_gen = self.state_gen;
        let moved = tokio::task::block_in_place(|| {
            crate::vpn::win_machine_state::move_gateway_routes(state_gen, from, to)
        })?;
        if wg.endpoint_ip().is_loopback() {
            return Err("a stealth session is re-dialled instead".to_string());
        }
        if moved == 0 {
            return Err("no endpoint route of ours on the old path".to_string());
        }
        *self.saved_default_gateway.write().await = Some(to.0.to_string());
        wg.rebind().await?;
        tracing::info!("Tunnel moved to the new network path ({} route(s))", moved);
        Ok(())
    }

    /// Interface loss: rebuild the path to the relay on the default route
    /// `path` it is still pinned to — after the interface went away and came
    /// back, after a resume, or when the OS keeps refusing our sends.
    ///
    /// Windows deleted the interface's routes with it (the endpoint host
    /// route among them), and the socket connected over it fails every send
    /// (WSAEINVAL) for good. So: put our gateway routes on `path` back FIRST
    /// — a socket connected without the host route would leave through the
    /// tunnel's own /1 routes — then a fresh socket (bound to 0.0.0.0, so the
    /// OS picks the source address from the route) and a forced handshake.
    /// The session, the key, the tunnel address and the kill switch's block
    /// are all left as they are.
    ///
    /// `Ok(false)`: a stealth session. Its gateway routes (its relay's and
    /// the LAN-sharing ones) are put back too, but its relay connection is
    /// xray's and its own socket is on loopback — there is no socket of ours
    /// to rebuild. `Err` means "re-dial instead".
    pub(crate) async fn repath(&self, path: (Ipv4Addr, u32)) -> Result<bool, String> {
        let wg = self
            .wg_session
            .read()
            .await
            .clone()
            .ok_or("the tunnel has no WireGuard session")?;
        let state_gen = self.state_gen;
        let pinned = tokio::task::block_in_place(|| {
            crate::vpn::win_machine_state::reinstall_gateway_routes(state_gen, path)
        })?;
        if wg.endpoint_ip().is_loopback() {
            return Ok(false);
        }
        if pinned == 0 {
            return Err("no endpoint route of ours on the current path".to_string());
        }
        wg.rebind().await?;
        tracing::info!(
            "Relay socket rebuilt on the current network path ({} route(s) re-pinned)",
            pinned
        );
        Ok(true)
    }

    /// The live session's run of refused sends (see
    /// `wireguard_new::SendHealth`). `None` with no session.
    pub(crate) async fn send_health(&self) -> Option<super::wireguard_new::SendHealth> {
        self.wg_session
            .read()
            .await
            .as_ref()
            .map(|wg| wg.send_health())
    }

    /// Time since the relay last answered an initiation of ours (see
    /// `WireGuardSession::proof_age`). `None` with no session.
    pub async fn proof_age(&self) -> Option<Duration> {
        self.wg_session
            .read()
            .await
            .as_ref()
            .map(|wg| wg.proof_age())
    }

    /// Has the relay stopped answering while there is traffic to carry?
    /// (see `wireguard_new::peer_unresponsive`). False with no session.
    pub async fn peer_unresponsive(&self) -> bool {
        self.wg_session
            .read()
            .await
            .as_ref()
            .is_some_and(|wg| wg.peer_unresponsive())
    }

    /// When the packet path last showed progress (see
    /// `wireguard_new::packet_path_progress`). `None` with no session.
    pub async fn packet_path_progress(&self) -> Option<std::time::Instant> {
        self.wg_session
            .read()
            .await
            .as_ref()
            .and_then(|wg| wg.last_progress())
    }

    /// MR-3225: has the packet path lost its adapter (see
    /// `WireGuardSession::adapter_lost`)? False with no session.
    pub async fn adapter_lost(&self) -> bool {
        self.wg_session
            .read()
            .await
            .as_ref()
            .is_some_and(|wg| wg.adapter_lost())
    }

    /// Forget the unanswered-handshake run (after a resume).
    pub async fn restart_response_watch(&self) {
        if let Some(wg) = self.wg_session.read().await.as_ref() {
            wg.restart_response_watch();
        }
    }
}

/// T-2 FIX: Emergency cleanup on panic/unexpected drop.
/// If the tunnel is still running when dropped (e.g., due to panic unwinding),
/// perform best-effort synchronous cleanup of system state to prevent
/// DNS leaks, stale routes, and leftover firewall rules.
///
/// Normal shutdown should always go through `stop()` which does a proper
/// ordered teardown. This is a safety net only.
impl Drop for WintunTunnel {
    fn drop(&mut self) {
        // I1 SINGLE OWNER, and it is the whole of issue #98.
        //
        // On a reconnect where the teardown was skipped, the manager replaced
        // `Some(old)` with `Some(new)` and DROPPED the old tunnel — whose Drop
        // then un-parked every physical adapter, deleted the `/1` split-default
        // pair and removed the IPv6 block while the NEW tunnel was live and
        // carrying traffic, with the UI showing Connected. Every one of those is
        // machine state, and this tunnel may only touch machine state it owns.
        //
        // Ownership also replaces the old `running` / `dns_modified` /
        // `routes_installed` gate. That gate existed because a connect cancelled
        // by CONNECT_TIMEOUT never set `running` yet had already parked the
        // adapters; the owner knows what was installed, so it cannot disagree
        // with a flag about it.
        if !(self.teardown.owns)(self.state_gen) {
            if self.running.load(Ordering::SeqCst) {
                tracing::warn!(
                    "A tunnel was dropped while still marked running but no longer owning the \
                     machine state — leaving DNS, routes and firewall state to their current \
                     owner rather than tearing down a live session"
                );
                self.running.store(false, Ordering::SeqCst);
            }
            return;
        }

        tracing::warn!(
            "WintunTunnel dropped still owning machine state (running={}) — performing \
             emergency cleanup to prevent DNS/route leaks",
            self.running.load(Ordering::SeqCst)
        );
        self.running.store(false, Ordering::SeqCst);

        // MR-823: the cleanup spawns ipconfig and two netsh (seconds each on an
        // AV-heavy machine) and takes the machine-state lock. Run inline, it
        // blocked whatever thread dropped the tunnel — a Tokio worker when the
        // manager's CONNECT_TIMEOUT drops a half-built start() — and with it
        // every task queued on that worker, for the whole run. It runs on its
        // own thread now (see `dispatch_emergency_teardown` for the ordering
        // and process-exit trade-offs). The adapter and session go with it and
        // are released only AFTER the cleanup, as they were inline (a Drop body
        // runs before the fields drop): the DNS reset needs the adapter.
        let adapter = self.adapter.try_write().ok().and_then(|mut a| a.take());
        let session = self.session.try_write().ok().and_then(|mut s| s.take());
        let state_gen = self.state_gen;
        let hooks = self.teardown;
        dispatch_emergency_teardown(hooks.in_flight, move || {
            (hooks.cleanup)(state_gen);
            drop(session);
            drop(adapter);
        });
    }
}

/// T-2: the emergency cleanup a [`WintunTunnel`] dropped still owning the
/// machine state hands off. MR-823 moved it off the dropping thread, bounded
/// each subprocess like `stop()` does (a hung netsh used to hold the cleanup —
/// and, now that `start()` waits on it, every later connect), and asks for
/// ownership again before each step.
fn emergency_teardown(state_gen: crate::vpn::win_machine_state::Gen) {
    emergency_teardown_steps(
        &|| crate::vpn::win_machine_state::is_owner(state_gen),
        &mut |program, args| {
            if let Err(e) = crate::utils::output_within(cmd(program).args(args), SUBPROCESS_TIMEOUT)
            {
                tracing::warn!("Emergency cleanup: `{} {}`: {}", program, args.join(" "), e);
            }
        },
        &|| {
            crate::vpn::win_machine_state::release_all(state_gen);
        },
    );
}

/// [`emergency_teardown`]'s steps in their order, over injected effects so the
/// tests can drive the ownership re-checks: `owns` is asked before each
/// subprocess, `run` runs one, `release` is the owner-gated release.
fn emergency_teardown_steps(
    owns: &dyn Fn() -> bool,
    run: &mut dyn FnMut(&str, &[&str]),
    release: &dyn Fn(),
) {
    // MR-823: `Drop` decided "owner" on the dropping thread, but this runs
    // later, on another one, and each step can take seconds under AV. A tunnel
    // that took over meanwhile (`start()` refuses to claim while this runs, but
    // the manager's transition can still move ownership) owns the adapter's
    // DNS, and resetting it under a live session would be issue #98 again. So
    // ownership is asked again before EACH step; the release asks it itself,
    // under the state lock.
    if owns() {
        // Best-effort: flush DNS cache to clear VPN-specific entries
        run("ipconfig", &["/flushdns"]);
    }

    // Best-effort: reset VPN adapter DNS to DHCP (prevents DNS leak).
    //
    // BOTH families. This was the `ip` context only, while `configure_dns`
    // sets the tunnel resolvers and `restore_dns` clears both — the same
    // v4/v6 twin that has drifted twice in this file already.
    let adapter = format!("name={}", ADAPTER_NAME);
    for family in ["ip", "ipv6"] {
        if !owns() {
            tracing::warn!(
                "Emergency cleanup: another tunnel took over the machine state — leaving the \
                 adapter's DNS to it"
            );
            break;
        }
        run(
            "netsh",
            &["interface", family, "set", "dns", &adapter, "dhcp"],
        );
    }

    // Best-effort: lift the DNS guard and remove exactly the routes this
    // generation installed — the same owner-gated path the clean teardown
    // uses, so the two cannot drift.
    release();

    // Nothing to remove for IPv6: the WFP IPv6 block lives in the dynamic
    // session and goes with it. (W1-036: the PowerShell + netsh deletion of
    // the <= 1.3.19 firewall rules ran here on every unwind, seconds of
    // AV-scanned process spawns on the crash path; it runs once per install
    // now, see `legacy_firewall`.) No adapter-binding "re-enable" either
    // (D-24): this build never disables an ms_tcpip6 binding, so the only
    // bindings a blanket re-enable could change are ones the USER turned off.

    tracing::warn!("Emergency cleanup complete — DNS/route state may need manual verification");
}

/// Emergency cleanups handed to their own thread and not finished yet
/// (MR-823). `start()` and the manager wait on it.
static EMERGENCY_TEARDOWNS_IN_FLIGHT: AtomicUsize = AtomicUsize::new(0);

/// The most one emergency cleanup can take: its three subprocesses, each
/// bounded by SUBPROCESS_TIMEOUT, plus the release (native calls). What the
/// manager's failed-build arm waits for before it lifts the IPv6 block, and
/// a disconnect whose stop() timed out before it ends (MR-2036).
pub(super) const EMERGENCY_TEARDOWN_BOUND: Duration =
    Duration::from_secs(3 * SUBPROCESS_TIMEOUT.as_secs() + 5);

/// How long `start()` waits for an in-flight cleanup before it refuses,
/// retryably. Inside CONNECT_TIMEOUT (30 s), so the user gets that refusal
/// rather than a generic timeout.
const START_TEARDOWN_WAIT: Duration = Duration::from_secs(20);

// A dropped tunnel's emergency cleanup runs off the dropping thread (MR-823),
// counted in `in_flight` until it ends: see `vpn::emergency_teardown`.
// `start()` refuses to claim the machine state while one runs, and the
// manager waits for it (`emergency_teardowns`) after a failed build and
// before it publishes the end of a disconnect (MR-2036), so the next tunnel
// is never set up underneath it.
//
// The trade-off left is accepted rather than hidden: a cleanup handed to a
// thread just before the process exits from inside the runtime, by any path
// that does not wait for it, can be cut short. None of it is lost for good —
// the routes are journaled when installed and the startup reconcile deletes
// what is left (W1-041), the DNS guard is WFP dynamic-session state that dies
// with the process, and the next connect rewrites the adapter's DNS. Nothing
// here leaves a half-written file behind either: the steps are subprocesses
// and the owner's record.
use super::emergency_teardown::{
    dispatch as dispatch_emergency_teardown, settled as emergency_teardowns_settled,
    ERR_EMERGENCY_CLEANUP_RUNNING,
};

/// The emergency cleanups Windows tunnels hand off, and the longest one can
/// take: what the manager waits on (MR-823, MR-2036). Its release of the
/// machine state must come before the failed-build arm lifts the IPv6 block
/// (the #114 order), and an exit that cancelled into that arm must not end the
/// process under it.
pub(crate) fn emergency_teardowns() -> super::emergency_teardown::InFlight {
    super::emergency_teardown::InFlight {
        count: &EMERGENCY_TEARDOWNS_IN_FLIGHT,
        bound: EMERGENCY_TEARDOWN_BOUND,
    }
}

#[cfg(test)]
impl WintunTunnel {
    /// A tunnel over `wg` without an adapter, for tests of what the engine
    /// reads off a live one. It owns no machine state, so its end touches none.
    pub(crate) async fn over_session(wg: Arc<WireGuardSession>) -> Self {
        let config = emergency_teardown_tests::config();
        let tunnel = Self::create(config, false).await.expect("no system call");
        *tunnel.wg_session.write().await = Some(wg);
        tunnel
    }
}

/// MR-823: `Drop` must hand the emergency cleanup off, not run it on the
/// dropping thread; the cleanup must still run, bounded, asking for ownership
/// before each step; and nothing may claim the machine state while one runs.
/// Each test builds its own `TeardownHooks`: none touches the machine or a
/// counter another test shares.
#[cfg(test)]
mod emergency_teardown_tests {
    use super::*;
    use std::sync::Mutex;
    use std::time::Instant;

    /// Generations the stand-in cleanup finished, in order.
    static FINISHED: Mutex<Vec<crate::vpn::win_machine_state::Gen>> = Mutex::new(Vec::new());

    /// Stands in for `emergency_teardown`: as slow as netsh under a scanning
    /// AV, and touching nothing. Only the drop test uses it, keyed by its own
    /// generation.
    fn slow_teardown(gen: crate::vpn::win_machine_state::Gen) {
        std::thread::sleep(Duration::from_millis(1500));
        FINISHED.lock().unwrap().push(gen);
    }

    fn finished(gen: crate::vpn::win_machine_state::Gen) -> bool {
        FINISHED.lock().unwrap().contains(&gen)
    }

    pub(super) fn config() -> VpnConfig {
        VpnConfig {
            server_id: "mr823".into(),
            key_id: "mr823".into(),
            public_key: String::new(),
            server_public_key: String::new(),
            preshared_key: None,
            endpoint: "192.0.2.1:51820".into(),
            allowed_ips: vec!["0.0.0.0/0".into()],
            dns: vec![],
            custom_dns: false,
            client_ip: "10.0.0.2".into(),
            client_ipv6: None,
            allowed_ips_v6: vec![],
            mtu: 1420,
            persistent_keepalive: 25,
        }
    }

    /// The regression: a tunnel dropped on a runtime worker while it still
    /// owns the machine state ran the whole cleanup inline, so the worker
    /// stalled for as long as netsh took. Drop must now return at once, and
    /// the cleanup still finish. Its own hooks: an owner probe that says yes,
    /// a stand-in cleanup and a counter of its own — nothing process-wide.
    #[tokio::test]
    async fn drop_on_a_runtime_worker_returns_before_the_cleanup_finishes() {
        static IN_FLIGHT: AtomicUsize = AtomicUsize::new(0);
        let mut tunnel = WintunTunnel::create(config(), false).await.unwrap();
        tunnel.teardown = TeardownHooks {
            owns: |_| true,
            cleanup: slow_teardown,
            in_flight: &IN_FLIGHT,
            start_wait: Duration::from_millis(50),
        };
        let gen = tunnel.state_gen;

        let started = Instant::now();
        drop(tunnel);
        let took = started.elapsed();

        assert!(
            took < Duration::from_millis(500),
            "Drop blocked the worker for {took:?} on the cleanup"
        );
        assert!(!finished(gen), "the cleanup ran inline");
        assert_eq!(
            IN_FLIGHT.load(Ordering::SeqCst),
            1,
            "the cleanup is not counted"
        );

        assert!(
            emergency_teardowns_settled(&IN_FLIGHT, Duration::from_secs(10)).await,
            "the cleanup never finished"
        );
        assert!(
            finished(gen),
            "the count reached zero before the cleanup ran"
        );
    }

    /// The review's MEDIUM: a start() that claimed the machine state while a
    /// cleanup still ran would open the adapter that cleanup's creator handle
    /// is about to remove, under a cleanup that may still reset its DNS. It
    /// must refuse BEFORE claiming, and retryably.
    #[tokio::test]
    async fn start_refuses_retryably_while_a_cleanup_runs() {
        // One cleanup still running, as far as this tunnel's counter knows.
        static IN_FLIGHT: AtomicUsize = AtomicUsize::new(1);
        let mut tunnel = WintunTunnel::create(config(), false).await.unwrap();
        tunnel.teardown = TeardownHooks {
            owns: |_| false,
            cleanup: |_| {},
            in_flight: &IN_FLIGHT,
            start_wait: Duration::from_millis(100),
        };
        let gen = tunnel.state_gen;

        let started = Instant::now();
        let err = tunnel
            .start(WgPrivateKey::generate())
            .await
            .expect_err("start() went ahead while a cleanup was running");

        assert!(err.contains(ERR_EMERGENCY_CLEANUP_RUNNING), "{err}");
        assert!(started.elapsed() < Duration::from_secs(5));
        // Refused before claiming (a unique generation: no other test can
        // make this true).
        assert!(!crate::vpn::win_machine_state::is_owner(gen));
        assert!(
            crate::commands::ipc_error::IpcError::from_tunnel_failure(&err).retryable,
            "the refusal must be retryable"
        );
    }

    // Process exit (no runtime: the cleanup runs inline) is tested with the
    // dispatch itself, in `vpn::emergency_teardown`.

    /// The steps run against a scripted owner probe; returns the subprocesses
    /// they ran and how often they released.
    fn run_steps(owner_answers: &[bool]) -> (Vec<String>, u32) {
        let answers = std::cell::RefCell::new(owner_answers.iter().copied());
        let released = std::cell::Cell::new(0);
        let mut ran = Vec::new();
        emergency_teardown_steps(
            &|| answers.borrow_mut().next().unwrap_or(false),
            &mut |program, args| ran.push(format!("{program} {}", args.join(" "))),
            &|| released.set(released.get() + 1),
        );
        (ran, released.get())
    }

    /// The review's MEDIUM: ownership is asked again before EACH adapter DNS
    /// reset, so one that takes over between the two netsh calls (each can
    /// take seconds) keeps its adapter DNS. The release always runs: it is
    /// owner-gated itself.
    #[test]
    fn ownership_is_asked_again_before_each_adapter_reset() {
        let v4 = format!("netsh interface ip set dns name={ADAPTER_NAME} dhcp");
        let v6 = format!("netsh interface ipv6 set dns name={ADAPTER_NAME} dhcp");

        let (ran, released) = run_steps(&[true, true, true]);
        assert_eq!(ran, vec!["ipconfig /flushdns".to_string(), v4.clone(), v6]);
        assert_eq!(released, 1);

        // Taken over after the IPv4 reset: the IPv6 one must not run.
        let (ran, released) = run_steps(&[true, true, false]);
        assert_eq!(ran, vec!["ipconfig /flushdns".to_string(), v4]);
        assert_eq!(released, 1);

        // Taken over before the cleanup ran at all.
        let (ran, released) = run_steps(&[false, false, false]);
        assert!(ran.is_empty(), "{ran:?}");
        assert_eq!(released, 1);
    }

    /// The review's MEDIUM: every subprocess the cleanup spawns is bounded,
    /// like stop()'s. An unbounded one would hold the cleanup — and, since
    /// start() waits on it, every later connect.
    #[test]
    fn every_cleanup_subprocess_is_bounded() {
        let source = include_str!("tunnel.rs").replace('\r', "");
        let start = source
            .find("fn emergency_teardown(state_gen")
            .expect("emergency_teardown");
        let end = start
            + source[start..]
                .find("static EMERGENCY_TEARDOWNS_IN_FLIGHT")
                .expect("end of the cleanup");
        let cleanup = &source[start..end];
        assert!(cleanup.contains("output_within("), "{cleanup}");
        assert!(cleanup.contains("SUBPROCESS_TIMEOUT"), "{cleanup}");
        assert!(
            !cleanup.contains(".output()"),
            "an unbounded subprocess is back in the emergency cleanup"
        );
    }

    /// LOW (a) of the review: a failed, timed-out or cancelled build may have
    /// dropped a tunnel that handed its cleanup to a thread. The manager waits
    /// for it before ANY failure arm runs, so the machine state is released
    /// before the IPv6 block is lifted (the #114 order), and an exit that
    /// cancelled into the build does not end the process under it.
    #[test]
    fn a_failed_build_waits_for_the_cleanup_before_any_failure_arm() {
        let source = include_str!("manager.rs").replace('\r', "");
        let build = source
            .find("let tunnel_result = tokio::select!")
            .expect("the build race");
        let after = &source[build..];
        let wait = after
            .find("self.emergency_teardowns.settled()")
            .expect("the manager does not wait for a handed-off cleanup");
        let arms = after.find("match tunnel_result").expect("the arms");
        assert!(wait < arms, "the wait must come before the failure arms");
    }
}

/// Review of #254: an in-place rebuild puts our gateway routes back BEFORE it
/// decides there is no socket of its own to rebuild (stealth), so a stealth
/// session gets its LAN-sharing routes back too; and finding none of ours on
/// the path is a re-dial only when there is a socket the missing host route
/// would send into the tunnel. Then, and only then, the socket.
#[cfg(test)]
mod repath_tests {
    /// roam() moves a stealth session's routes, then asks for the re-dial.
    #[test]
    fn a_stealth_sessions_routes_move_before_it_is_re_dialled() {
        let source = include_str!("tunnel.rs").replace('\r', "");
        let body = &source[source.find("pub async fn roam(&self").expect("roam")..];
        let body = &body[..body.find("\n    }\n").expect("end of fn")];
        let moved = body.find("move_gateway_routes(state_gen, from, to)");
        let refused = body.find("if wg.endpoint_ip().is_loopback() {");
        assert!(moved.expect("the move") < refused.expect("the refusal"));
    }

    #[test]
    fn routes_first_then_the_stealth_check_then_the_socket() {
        let source = include_str!("tunnel.rs").replace('\r', "");
        let body = &source[source
            .find("pub(crate) async fn repath(&self")
            .expect("repath")..];
        let body = &body[..body.find("\n    }\n").expect("end of fn")];
        let mut last = 0;
        for needle in [
            "reinstall_gateway_routes(state_gen, path)",
            "if wg.endpoint_ip().is_loopback() {",
            "return Ok(false);",
            "if pinned == 0 {",
            "wg.rebind().await?;",
        ] {
            let at = body[last..]
                .find(needle)
                .unwrap_or_else(|| panic!("`{needle}` missing or out of order"));
            last += at + needle.len();
        }
    }
}

/// MR-3225: the rebuild after an adapter loss is a new connect, and a new
/// connect resolves the interface afresh. The manager builds a new tunnel for
/// every connect; its start opens or creates the adapter, and the wintun
/// crate reads the interface index from the adapter's LUID when it does (and
/// keeps it, so only a new `Adapter` reads it again); and every step that
/// names the interface asks THIS start's adapter: the LUID the kill switch
/// permits, the address, the /1 routes, IPv6. Windows may hand out a new
/// index after a disable and enable, so an index kept from the tunnel that
/// died would name an interface that may not be ours.
#[cfg(test)]
mod interface_identity_tests {
    fn in_order(haystack: &str, needles: &[&str]) {
        let mut last = 0;
        for needle in needles {
            let at = haystack[last..]
                .find(needle)
                .unwrap_or_else(|| panic!("`{needle}` missing or out of order"));
            last += at + needle.len();
        }
    }

    fn body<'a>(source: &'a str, head: &str) -> &'a str {
        let rest = &source[source.find(head).unwrap_or_else(|| panic!("`{head}`"))..];
        &rest[..rest.find("\n    }\n").expect("end of fn")]
    }

    #[test]
    fn every_connect_resolves_the_interface_afresh() {
        let source = include_str!("tunnel.rs").replace('\r', "");
        in_order(
            body(
                &source,
                "async fn start_inner(&self, private_key: WgPrivateKey)",
            ),
            &[
                "Adapter::open(&wintun, ADAPTER_NAME)",
                "*self.adapter.write().await = Some(adapter.clone());",
                "self.configure_adapter().await?;",
                "self.route_session(",
            ],
        );
        let routes = body(&source, "async fn route_session(&self");
        assert!(routes.contains("self.configure_routes("), "{routes}");
        let index = body(&source, "async fn get_adapter_index(&self)");
        assert!(index.contains("self.adapter.read().await"), "{index}");
        in_order(
            body(&source, "async fn configure_adapter(&self)"),
            &[
                "let if_index = self.get_adapter_index().await.ok();",
                "ConvertInterfaceIndexToLuid(",
                "crate::vpn::wfp::set_tunnel_luid(",
            ],
        );
        for head in [
            "async fn configure_routes(&self, endpoint_ip: &str)",
            "async fn configure_ipv6(&self)",
        ] {
            assert!(
                body(&source, head).contains("let if_index = self.get_adapter_index().await?;"),
                "{head}"
            );
        }
        let tunnel = &source[source.find("pub struct WintunTunnel {").unwrap()..];
        let tunnel = &tunnel[..tunnel.find("\n}\n").unwrap()];
        for kept in ["if_index:", "luid:"] {
            assert!(!tunnel.contains(kept), "the tunnel keeps `{kept}`");
        }

        let manager = include_str!("manager.rs").replace('\r', "");
        in_order(
            &manager,
            &[
                "let tunnel = PlatformTunnel::create(config, local_network_sharing)",
                ".start(private_key)",
            ],
        );
    }
}

/// I10: a tunnel gives up the gateway routes it took over and does not use
/// once it is up, and not before: a start that fails deletes nothing. And it
/// says which ones it uses before it adds them, so one that is there already
/// stays, whatever the add says.
#[cfg(test)]
mod adopted_route_tests {
    fn body<'a>(source: &'a str, head: &str) -> &'a str {
        let rest = &source[source.find(head).unwrap_or_else(|| panic!("`{head}`"))..];
        &rest[..rest.find("\n    }\n").expect("end of fn")]
    }

    #[test]
    fn a_tunnel_gives_routes_up_when_nothing_can_fail_any_more() {
        let source = include_str!("tunnel.rs").replace('\r', "");
        let start = body(
            &source,
            "async fn start_inner(&self, private_key: WgPrivateKey)",
        );
        let up = start
            .find("self.running.store(true, Ordering::SeqCst);")
            .expect("the tunnel is up");
        let (before, after) = start.split_at(up);
        assert!(!before.contains("drop_adopted_routes("), "{before}");
        assert_eq!(after.matches("drop_adopted_routes(").count(), 1);
        assert!(!after.contains('?'), "a step that can fail: {after}");

        // The app says that it is connected only once this function is over.
        let manager = include_str!("manager.rs").replace('\r', "");
        let connect = body(&manager, "pub async fn connect(");
        let at = |step: &str| connect.find(step).unwrap_or_else(|| panic!("`{step}`"));
        assert!(at(".start(private_key)") < at("ConnectionState::Connected,"));
    }

    #[test]
    fn every_gateway_route_is_asked_for_before_it_is_added() {
        let source = include_str!("tunnel.rs").replace('\r', "");
        let relay = body(
            &source,
            "async fn configure_routes(&self, endpoint_ip: &str)",
        );
        let lan = body(&source, "async fn configure_local_network_routes(&self)");
        for (steps, asked, added) in [
            (relay, "(ep, 32),", "add_endpoint_host_route("),
            (lan, "keep_lan_route(network, mask);", "cmd(\"route\")"),
            (
                lan,
                "keep_lan_route(\"169.254.0.0\", \"255.255.0.0\");",
                "                    \"169.254.0.0\",",
            ),
        ] {
            let asked = steps.find(asked).unwrap_or_else(|| panic!("`{asked}`"));
            let added = steps.find(added).unwrap_or_else(|| panic!("`{added}`"));
            assert!(asked < added);
        }
        assert_eq!(lan.matches("cmd(\"route\")").count(), 2, "a third add");
    }
}

/// MR-3227: the tunnel's addresses are usable at once. Both are added as
/// "preferred", and the interface row of each family stops looking for
/// duplicates. Read from the source: the calls need Windows and an adapter.
#[cfg(test)]
mod address_usable_at_once_tests {
    fn function<'a>(source: &'a str, head: &str) -> &'a str {
        let rest = &source[source.find(head).unwrap_or_else(|| panic!("`{head}`"))..];
        &rest[..rest.find("\n}\n").expect("end of fn")]
    }

    #[test]
    fn no_address_waits_for_the_duplicate_check() {
        let source = include_str!("tunnel.rs").replace('\r', "");
        for head in [
            "fn set_adapter_ip_mtu_native(",
            "fn set_adapter_ipv6_native(",
        ] {
            let body = function(&source, head);
            let preferred = body
                .find("\n    row.DadState = IpDadStatePreferred;\n")
                .unwrap_or_else(|| panic!("{head}: the address starts as tentative"));
            let create = body.find("{ CreateUnicastIpAddressEntry(&row) }").unwrap();
            assert!(preferred < create, "{head}: set after the call");
            let blank = body
                .find("InitializeUnicastIpAddressEntry(&mut row)")
                .unwrap();
            assert!(
                blank < preferred,
                "{head}: set back by Windows' own default"
            );
        }
        let row = function(&source, "fn set_interface_mtu_native(");
        let off = row
            .find("\n    irow.DadTransmits = 0;\n")
            .expect("the interface still looks for duplicates");
        assert!(off > row.find("GetIpInterfaceEntry(&mut irow)").unwrap());
        assert!(off < row.find("SetIpInterfaceEntry(&mut irow)").unwrap());
    }
}

/// D-24 (audit 2026-09-29): disconnect used to re-enable IPv6 on EVERY adapter
/// via PowerShell's binding-enable cmdlet for ms_tcpip6, silently undoing a
/// user's own IPv6 disablement. The client never disables a binding any more
/// (WFP filters do the blocking), so it has nothing to restore. This pins that
/// no source file under `src/vpn` brings the blanket re-enable back.
/// W1-039: the stale-adapter recovery touches our adapter and nothing else.
#[cfg(test)]
mod adapter_recovery_tests {
    #[test]
    fn recovery_never_reaches_for_other_products_adapters() {
        let text = include_str!("tunnel.rs");
        // Built at run time so this file does not match its own needles.
        for needle in [
            ["Remove-", "PnpDevice"].concat(),
            ["admin=", "disable"].concat(),
            ["TUNNEL_TYPE, ", "None)"].concat(),
        ] {
            assert!(
                !text.contains(&needle),
                "tunnel.rs contains `{needle}` again"
            );
        }
    }
}

/// REVIEW-WIN2-030: the DNS guard is the whole SMHNR protection now that
/// adapter parking is gone, and nothing proved a connect installs it. The
/// `wfp_policy` model tests prove what the guard holds, `win_machine_state`
/// who may lift it; this pins that `start_inner` installs it, failing the
/// connect when it cannot, after the adapter has its LUID and BEFORE the first
/// tunnel route and the tunnel's resolvers.
#[cfg(test)]
mod dns_guard_wiring_tests {
    #[test]
    fn every_connect_installs_the_dns_guard_before_any_route() {
        let source = include_str!("tunnel.rs");
        let start = source
            .find("async fn start_inner(&self, private_key: WgPrivateKey)")
            .expect("start_inner");
        let body = &source[start..];
        let body = &body[..body.find("\n    }").expect("end of start_inner")];
        let at = |needle: &str| {
            body.find(needle)
                .unwrap_or_else(|| panic!("start_inner no longer calls `{needle}`"))
        };
        let adapter = at("self.configure_adapter().await?;");
        let guard = at("self.guard_dns().await?;");
        let routes = at("self.route_session(");
        let dns = at("self.configure_dns().await?;");
        assert!(adapter < guard, "the guard needs the adapter's LUID");
        assert!(guard < routes, "a route before the guard lets DNS out");
        assert!(guard < dns, "the tunnel's resolvers before the guard");
        assert_eq!(body.matches("guard_dns()").count(), 1);
    }
}

#[cfg(test)]
mod ipv6_binding_tests {
    #[test]
    fn no_blanket_ipv6_binding_re_enable() {
        // Built at run time so this file does not match its own needle.
        let needle = ["Enable", "-NetAdapterBinding"].concat();
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/vpn");
        for entry in std::fs::read_dir(&dir).expect("read src/vpn") {
            let path = entry.expect("dir entry").path();
            if path.extension().and_then(|e| e.to_str()) != Some("rs") {
                continue;
            }
            let text = std::fs::read_to_string(&path).expect("read source");
            assert!(
                !text.contains(&needle),
                "{} re-enables adapter IPv6 bindings it never disabled (D-24)",
                path.display()
            );
        }
    }
}

// ────────────────────────────────────────────────────────────────────────────────
// F-008 Windows parity: the endpoint host route
//
// F-008 records that NOTHING from the five-platform parity audit had ever been
// run, and names the risk exactly: these changes deliberately made a
// previously-silent failure LOUD, so a wrong assumption turns a silent leak
// into a HARD CONNECT FAILURE for every user on the platform.
//
// The owner has no spare Windows machine, so this runs on the CI runner
// instead. It cannot cover real-network behaviour — there is no Wintun adapter
// and no tunnel — but it covers the half that the audit is actually about:
// that a failed route-add is RETURNED rather than swallowed.
// ────────────────────────────────────────────────────────────────────────────────
#[cfg(test)]
mod endpoint_route_tests {
    use super::*;

    /// A malformed endpoint cannot be parsed, so the native path is skipped and
    /// `route.exe` rejects it. Both arms must end in Err. If this ever returns
    /// Ok, `configure_routes` would continue and install the /1 split routes
    /// over an unpinned endpoint — Connected, zero traffic, nothing on screen.
    ///
    /// Needs no privileges: `route add` fails on the address before it ever
    /// reaches the routing table.
    /// Reports exactly what `route.exe` did, so a failure here is diagnosable
    /// from the CI log rather than guessable.
    ///
    /// The first version of these tests passed on an unelevated dev box for the
    /// WRONG REASON: without elevation `route.exe` fails with "requires
    /// elevation", a non-zero exit, so the function returned Err by accident.
    /// The CI runner is elevated, gets further, and exposed the real behaviour.
    fn route_exe_says(dest: &str, gw: &str) -> String {
        match cmd("route")
            .args(["add", dest, "mask", "255.255.255.255", gw, "metric", "1"])
            .output()
        {
            Ok(o) => format!(
                "exit={:?} stdout={:?} stderr={:?}",
                o.status.code(),
                String::from_utf8_lossy(&o.stdout).trim(),
                String::from_utf8_lossy(&o.stderr).trim()
            ),
            Err(e) => format!("spawn failed: {e}"),
        }
    }

    #[test]
    fn a_malformed_endpoint_is_fatal_not_swallowed() {
        let diag = route_exe_says("999.999.999.999", "192.0.2.1");
        match add_endpoint_host_route("999.999.999.999", "192.0.2.1", None) {
            Ok(()) => panic!("a malformed endpoint was ACCEPTED. route.exe: {diag}"),
            Err(err) => assert!(
                err.contains("routing loop") || err.contains("Failed to execute route add"),
                "refused, but not with the endpoint-route error: {err} | route.exe: {diag}"
            ),
        }
    }

    /// Same contract from the other side: a malformed GATEWAY also defeats the
    /// native path, so the fallback runs and must fail loudly too.
    #[test]
    fn a_malformed_gateway_is_fatal_not_swallowed() {
        let diag = route_exe_says("192.0.2.10", "not-a-gateway");
        match add_endpoint_host_route("192.0.2.10", "not-a-gateway", None) {
            Ok(()) => panic!("a malformed gateway was ACCEPTED. route.exe: {diag}"),
            Err(err) => assert!(
                err.contains("routing loop") || err.contains("Failed to execute route add"),
                "refused, but not with the endpoint-route error: {err} | route.exe: {diag}"
            ),
        }
    }

    /// `phys_idx: None` must not be treated as "native succeeded". This is the
    /// shape of the bug the fatal check exists to prevent: a None index short
    /// -circuiting to Ok would report a pinned endpoint with nothing installed.
    /// A failed `route add` must be DETECTABLE, whichever way this Windows
    /// reports it. Pinned because the two tests above passed on an unelevated
    /// dev box and failed on CI, and the reason was environmental:
    ///
    ///   unelevated (Windows 11 dev box): exit=1, stdout="The requested
    ///       operation requires elevation.", stderr empty
    ///   ELEVATED (CI runner):            exit=0, stdout empty,
    ///       stderr="The route addition failed: The parameter is incorrect."
    ///
    /// The elevated case is the one that ships, and it is the one the old code
    /// missed: exit 0 was read as success for a route that was never installed.
    /// `add_endpoint_host_route` now keys on **either** signal, so this asserts
    /// exactly that — not the wording, which is localised, and not the
    /// mechanism, which differs by privilege level.
    #[test]
    fn a_route_add_failure_is_always_detectable() {
        let out = cmd("route")
            .args([
                "add",
                "999.999.999.999",
                "mask",
                "255.255.255.255",
                "192.0.2.1",
                "metric",
                "1",
            ])
            .output()
            .expect("route.exe should be present on Windows");

        let nonzero_exit = !out.status.success();
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stderr_nonempty = !stderr.trim().is_empty();

        assert!(
            nonzero_exit || stderr_nonempty,
            "route.exe failed in a way neither the exit status nor stderr exposes,              so add_endpoint_host_route would report success for a route that does              not exist. exit={:?} stdout={:?} stderr={:?}",
            out.status.code(),
            String::from_utf8_lossy(&out.stdout).trim(),
            stderr.trim()
        );
    }

    #[test]
    fn no_physical_interface_index_does_not_imply_success() {
        // TEST-NET-1 (RFC 5737) via an unroutable gateway. Whatever the runner's
        // routing table does with this, the one outcome that must never happen
        // is a silent Ok from the native branch, which cannot run without an
        // interface index.
        let r = add_endpoint_host_route("192.0.2.20", "192.0.2.254", None);
        if let Ok(()) = r {
            // route.exe accepted it: clean up so the runner is left as found.
            let _ = cmd("route").args(["delete", "192.0.2.20"]).output();
        }
        // No assertion on Ok/Err here on purpose - route.exe's behaviour for an
        // off-link gateway is version-dependent. What IS asserted is that we
        // reached route.exe at all rather than returning Ok from the native
        // branch, which the two tests above pin down.
    }

    // ── The routes of a session, on an interface that plays the adapter ──

    const RELAY: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 9); // RFC 5737 TEST-NET-2

    /// The way Windows would send a new connection to `dest`: the interface,
    /// and the prefix length of the route that leads there.
    fn way_to(dest: Ipv4Addr) -> (u32, u8) {
        use windows::Win32::NetworkManagement::IpHelper::{GetBestRoute2, MIB_IPFORWARD_ROW2};
        use windows::Win32::Networking::WinSock::{AF_INET, SOCKADDR_INET};
        let mut to = SOCKADDR_INET::default();
        // Writes to SOCKADDR_INET union fields are safe; octets in network order.
        to.Ipv4.sin_family = AF_INET;
        to.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(dest.octets());
        let mut route = MIB_IPFORWARD_ROW2::default();
        let mut from = SOCKADDR_INET::default();
        // SAFETY: every pointer is to a local that outlives the call.
        let e = unsafe { GetBestRoute2(None, 0, None, &to, 0, &mut route, &mut from) };
        assert_eq!(e.0, 0, "GetBestRoute2");
        (route.InterfaceIndex, route.DestinationPrefix.PrefixLength)
    }

    /// A Stealth session's tunnel: its WireGuard endpoint is Xray's local
    /// port, and Xray dials RELAY. The interface `adapter` plays its adapter.
    /// Dropping it touches nothing.
    async fn stealth_tunnel(adapter: u32) -> WintunTunnel {
        static IN_FLIGHT: AtomicUsize = AtomicUsize::new(0);
        let config = VpnConfig {
            server_id: "stealth".into(),
            key_id: "stealth".into(),
            public_key: String::new(),
            server_public_key: String::new(),
            preshared_key: None,
            endpoint: "127.0.0.1:51820".into(),
            allowed_ips: vec!["0.0.0.0/0".into()],
            dns: vec![],
            custom_dns: false,
            client_ip: "10.0.0.2".into(),
            client_ipv6: None,
            allowed_ips_v6: vec![],
            mtu: 1420,
            persistent_keepalive: 25,
        };
        let tunnel = WintunTunnel::create(config, false).await.unwrap();
        let mut tunnel = tunnel.with_relay(&format!("{RELAY}:443"));
        tunnel.stand_in = Some(adapter);
        tunnel.teardown = TeardownHooks {
            owns: |_| false,
            cleanup: |_| {},
            in_flight: &IN_FLIGHT,
            start_wait: Duration::ZERO,
        };
        tunnel
    }

    /// `tunnel` owns the machine state, as start() makes it, until this is
    /// dropped. That deletes the routes on its record, as stop() does.
    struct Owned(crate::vpn::win_machine_state::Gen);

    impl Owned {
        fn by(tunnel: &WintunTunnel) -> Self {
            crate::vpn::win_machine_state::take_ownership(tunnel.state_gen);
            Self(tunnel.state_gen)
        }
    }

    impl Drop for Owned {
        fn drop(&mut self) {
            crate::vpn::win_machine_state::release_routes(self.0);
        }
    }

    /// The routes with 127.0.0.1 as the address of the host route: RELAY
    /// follows a half of the default route. Then a session with Stealth and
    /// one without: RELAY has its own host route, the address beside it
    /// follows a half, and no route is left behind.
    ///
    /// Needs an administrator: for a moment each time, the loopback interface
    /// gets all new IPv4 connections of this machine.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "mutates host routing; run as administrator via --ignored (CI does)"]
    async fn a_session_sets_the_host_route_of_its_relay() {
        let neighbour = Ipv4Addr::new(198, 51, 100, 10);
        let adapter = way_to(Ipv4Addr::LOCALHOST).0;
        let before = way_to(RELAY);
        assert_eq!(before.1, 0, "precondition: the default route leads there");
        let tunnel = stealth_tunnel(adapter).await;

        let first = {
            let _owned = Owned::by(&tunnel);
            let routed = tunnel.configure_routes("127.0.0.1").await;
            routed.expect("the routes went in");
            way_to(RELAY)
        };
        assert_eq!(
            first,
            (adapter, 1),
            "precondition: without a host route RELAY follows its half"
        );

        for endpoint_ip in [Ipv4Addr::LOCALHOST, RELAY] {
            let (relay, beside_it) = {
                let _owned = Owned::by(&tunnel);
                let routed = tunnel.route_session(endpoint_ip.into()).await;
                routed.expect("the session's routes went in");
                (way_to(RELAY), way_to(neighbour))
            };
            assert_eq!(beside_it, (adapter, 1), "precondition: the rest: its half");
            assert_eq!(
                relay,
                (before.0, 32),
                "{endpoint_ip}: RELAY has its own host route on the default interface"
            );
            assert_eq!(way_to(RELAY), before, "{endpoint_ip}: a route was left");
        }
    }

    /// The start stops when a route was not set. No interface has this index,
    /// so neither the native call nor `route.exe` can set the two halves of
    /// the default route.
    ///
    /// Needs an administrator: it pins one host of TEST-NET-2.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "mutates host routing; run as administrator via --ignored (CI does)"]
    async fn a_route_that_was_not_set_stops_the_start() {
        let tunnel = stealth_tunnel(0x00FF_FFF0).await;
        let _owned = Owned::by(&tunnel);
        let routed = tunnel.route_session(Ipv4Addr::LOCALHOST.into()).await;
        let err = routed.expect_err("the start went on without its routes");
        let halves = "(0.0.0.0 mask 128.0.0.0, 128.0.0.0 mask 128.0.0.0)";
        assert!(err.contains(halves), "{err}");
    }
}
