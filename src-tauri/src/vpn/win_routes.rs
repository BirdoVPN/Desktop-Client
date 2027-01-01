//! The routes a Windows connect puts on the tunnel interface for the tunnel
//! scope, as plain data. `tunnel.rs` adds exactly what these lists name.
//!
//! A default route goes in as two `/1` halves, the technique wireguard-windows
//! uses: they are more specific than any `/0`, so they win whatever its metric.
//! A list without both halves is refused.

use std::net::{Ipv4Addr, Ipv6Addr};

const HALVES_V4: [&str; 2] = ["0.0.0.0", "128.0.0.0"];
const HALF_MASK_V4: &str = "128.0.0.0";
const HALVES_V6: [Ipv6Addr; 2] = [
    Ipv6Addr::UNSPECIFIED,
    Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0),
];

/// Whether an IPv4 route is one of the two halves. A connect fails without
/// them; any other route is best-effort.
pub(crate) fn is_half_v4(network: &str, mask: &str) -> bool {
    mask == HALF_MASK_V4 && HALVES_V4.contains(&network)
}

/// Checks the answer of `route.exe add`: its exit code and what it wrote to
/// stderr (see `tunnel::add_endpoint_host_route`).
pub(crate) fn route_exe_added(output: &std::process::Output) -> bool {
    output.status.success() && output.stderr.trim_ascii().is_empty()
}

/// The IPv4 routes, as network and mask.
pub(crate) fn v4(allowed_ips: &[String]) -> Result<Vec<(String, String)>, String> {
    let mut routes = Vec::new();
    for cidr in allowed_ips {
        if cidr == "0.0.0.0/0" {
            for half in HALVES_V4 {
                routes.push((half.to_string(), HALF_MASK_V4.to_string()));
            }
        } else {
            routes.push(network_and_mask(cidr)?);
        }
    }
    for half in HALVES_V4 {
        if !routes
            .iter()
            .any(|(network, mask)| network == half && mask == HALF_MASK_V4)
        {
            return Err(format!(
                "Refusing to connect: no route for the half {half}/1 of the IPv4 space"
            ));
        }
    }
    Ok(routes)
}

/// The IPv6 routes, as network and prefix length.
pub(crate) fn v6(allowed_ips_v6: &[String]) -> Result<Vec<(Ipv6Addr, u8)>, String> {
    let mut routes = Vec::new();
    for cidr in allowed_ips_v6 {
        if cidr == "::/0" {
            routes.extend(HALVES_V6.map(|half| (half, 1)));
        } else {
            let route: (Ipv6Addr, u8) = cidr
                .split_once('/')
                .and_then(|(net, plen)| Some((net.parse().ok()?, plen.parse().ok()?)))
                .ok_or_else(|| format!("Invalid IPv6 CIDR: {cidr}"))?;
            routes.push(route);
        }
    }
    for half in HALVES_V6 {
        if !routes.contains(&(half, 1)) {
            return Err(format!(
                "Refusing to route IPv6: no route for the half {half}/1 of the IPv6 space"
            ));
        }
    }
    Ok(routes)
}

fn network_and_mask(cidr: &str) -> Result<(String, String), String> {
    let (network, prefix) = cidr
        .split_once('/')
        .ok_or_else(|| format!("Invalid CIDR: {cidr}"))?;
    let prefix = prefix
        .parse::<u32>()
        .ok()
        .filter(|prefix| *prefix <= 32)
        .ok_or_else(|| format!("Invalid prefix length: {prefix}"))?;
    let mask = u32::MAX.checked_shl(32 - prefix).unwrap_or(0);
    Ok((network.to_string(), Ipv4Addr::from(mask).to_string()))
}
