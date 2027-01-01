//! Unit tests for the VPN auto-reconnect, kill switch, and tunnel health modules
//!
//! These tests verify:
//! - Auto-reconnect configuration defaults and exponential backoff
//! - Kill switch state machine (init → activate → deactivate)
//! - Tunnel health check interval logic

#[cfg(test)]
mod auto_reconnect_tests {
    use super::super::auto_reconnect::AutoReconnectConfig;

    #[test]
    fn default_config_has_sane_values() {
        let config = AutoReconnectConfig::default();
        assert!(config.enabled);
        assert_eq!(config.initial_delay_ms, 1000);
        assert_eq!(config.max_delay_ms, 60000);
        assert_eq!(config.max_attempts, 10);
        assert!((config.backoff_multiplier - 2.0).abs() < f64::EPSILON);
        assert_eq!(config.health_check_interval_ms, 5000);
    }

    #[test]
    fn backoff_calculation_is_exponential() {
        // calculate_backoff(attempts, initial_delay, max_delay, multiplier) -> u64
        let initial = 1000u64;
        let max = 60000u64;
        let mult = 1.5f64;

        // attempt 0: 1000 * 1.5^0 = 1000
        let d0 = (initial as f64 * mult.powi(0)) as u64;
        assert_eq!(d0.min(max), 1000);

        // attempt 1: 1000 * 1.5^1 = 1500
        let d1 = (initial as f64 * mult.powi(1)) as u64;
        assert_eq!(d1.min(max), 1500);

        // attempt 2: 1000 * 1.5^2 = 2250
        let d2 = (initial as f64 * mult.powi(2)) as u64;
        assert_eq!(d2.min(max), 2250);

        // attempt 11: should be capped at max_delay
        let d11 = (initial as f64 * mult.powi(11)) as u64;
        assert_eq!(d11.min(max), max);
    }

    #[test]
    fn backoff_respects_max_delay_cap() {
        let initial = 5000u64;
        let max = 10000u64;
        let mult = 3.0f64;

        // attempt 1: 5000 * 3 = 15000 → capped at 10000
        let delay = (initial as f64 * mult.powi(1)) as u64;
        assert_eq!(delay.min(max), max);
    }

    #[test]
    fn backoff_with_zero_attempts_returns_initial() {
        let initial = 2000u64;
        let max = 60000u64;
        let mult = 2.0f64;

        let delay = (initial as f64 * mult.powi(0)) as u64;
        assert_eq!(delay.min(max), initial);
    }

    #[test]
    fn config_clone_is_independent() {
        let config1 = AutoReconnectConfig {
            enabled: true,
            initial_delay_ms: 500,
            max_delay_ms: 30000,
            max_attempts: 5,
            backoff_multiplier: 2.0,
            health_check_interval_ms: 3000,
        };
        let mut config2 = config1.clone();
        config2.enabled = false;
        config2.max_attempts = 20;

        assert!(config1.enabled);
        assert_eq!(config1.max_attempts, 5);
        assert!(!config2.enabled);
        assert_eq!(config2.max_attempts, 20);
    }
}

#[cfg(test)]
mod kill_switch_tests {
    /// Validate kill switch rule name constants (legacy netsh compat)
    #[test]
    fn rule_names_start_with_prefix() {
        let rules = vec![
            "BirdoVPN_BlockAll",
            "BirdoVPN_PermitVPN",
            "BirdoVPN_PermitLocalhost",
            "BirdoVPN_PermitDHCP",
            "BirdoVPN_BlockIPv6",
            "BirdoVPN_BlockSTUN",
            "BirdoVPN_BlockTURN",
        ];
        for rule in rules {
            assert!(
                rule.starts_with("BirdoVPN"),
                "Rule '{}' missing BirdoVPN prefix",
                rule
            );
        }
    }

    /// FIX-2-1: Validate WFP filter weight ordering.
    /// STUN blocks (15) > Permit exceptions (10) > Block-all catch-all (1).
    #[test]
    #[cfg(target_os = "windows")]
    #[allow(clippy::assertions_on_constants)] // asserting the real constants IS the point
    fn wfp_filter_weights_are_correctly_ordered() {
        // P1-dk-tautological-buffer-tests (twin): assert on the REAL wfp.rs
        // constants, not locally declared literals.
        use crate::vpn::wfp_policy::{WEIGHT_BLOCK_ALL, WEIGHT_BLOCK_STUN, WEIGHT_PERMIT};

        // Permits must override block-all
        assert!(
            WEIGHT_PERMIT > WEIGHT_BLOCK_ALL,
            "Permit weight must exceed block-all weight"
        );
        // STUN blocks must override permits
        assert!(
            WEIGHT_BLOCK_STUN > WEIGHT_PERMIT,
            "STUN block weight must exceed permit weight"
        );
    }

    /// FIX-2-1: Validate IPv4 address conversion for WFP.
    /// `u32::from(Ipv4Addr)` must produce the correct host-order value.
    #[test]
    fn ipv4_to_u32_conversion() {
        use std::net::Ipv4Addr;

        // 127.0.0.1 → 0x7F000001
        let ip = Ipv4Addr::new(127, 0, 0, 1);
        assert_eq!(u32::from(ip), 0x7F000001);

        // 255.0.0.0 mask → 0xFF000000
        let mask = Ipv4Addr::new(255, 0, 0, 0);
        assert_eq!(u32::from(mask), 0xFF000000);

        // /32 mask
        assert_eq!(0xFFFF_FFFFu32, u32::from(Ipv4Addr::new(255, 255, 255, 255)));
    }

    /// Validate IPv4 VPN server parsing
    #[test]
    fn vpn_server_ip_parsing() {
        use std::net::Ipv4Addr;

        let ip: Ipv4Addr = "10.0.0.1".parse().expect("valid IP");
        assert_eq!(ip.octets(), [10, 0, 0, 1]);

        let ip: Ipv4Addr = "185.210.92.34".parse().expect("valid IP");
        assert!(!ip.is_loopback());
        assert!(!ip.is_private());
    }

    /// Validate localhost is always permitted
    #[test]
    fn localhost_range_is_valid() {
        use std::net::Ipv4Addr;

        let localhost: Ipv4Addr = "127.0.0.1".parse().unwrap();
        assert!(localhost.is_loopback());

        let local_range: Ipv4Addr = "127.255.255.255".parse().unwrap();
        assert!(local_range.is_loopback());
    }

    /// Validate DHCP ports
    #[test]
    fn dhcp_ports_are_correct() {
        // DHCP client uses port 68, DHCP server uses port 67
        let dhcp_server_port: u16 = 67;
        let dhcp_client_port: u16 = 68;
        assert_ne!(dhcp_server_port, dhcp_client_port);
        assert!(dhcp_server_port < 1024); // privileged port
    }

    /// Validate STUN/TURN port range
    #[test]
    fn stun_turn_port_range_is_correct() {
        let stun_start: u16 = 3478;
        let stun_end: u16 = 3497;
        assert_eq!(stun_end - stun_start, 19);

        // Google STUN port
        let google_stun: u16 = 19302;
        assert!(google_stun > stun_end);
    }
}

#[cfg(test)]
mod tunnel_health_tests {
    use std::time::Duration;

    #[test]
    fn health_check_interval_is_reasonable() {
        let interval = Duration::from_millis(5000);
        assert!(interval.as_secs() >= 1, "Health check too frequent");
        assert!(interval.as_secs() <= 30, "Health check too infrequent");
    }

    #[test]
    fn reconnect_max_attempts_prevents_infinite_loop() {
        let max_attempts: u32 = 10;
        let initial_delay_ms: u64 = 1000;
        let max_delay_ms: u64 = 60000;
        let multiplier: f64 = 1.5;

        // Calculate total worst-case reconnect time
        let mut total_ms: u64 = 0;
        for attempt in 0..max_attempts {
            let delay = (initial_delay_ms as f64 * multiplier.powi(attempt as i32)) as u64;
            total_ms += delay.min(max_delay_ms);
        }

        // Should complete within 10 minutes worst case
        let total_secs = total_ms / 1000;
        assert!(
            total_secs < 600,
            "Total reconnect time {} exceeds 10 minutes",
            total_secs
        );
    }

    #[test]
    #[allow(clippy::assertions_on_constants)] // asserting the real constants IS the point
    fn buffer_pool_size_is_within_bounds() {
        // P1-dk-tautological-buffer-tests: assert on the REAL implementation
        // constants, not a locally declared literal — this is the invariant
        // buffer_pool.rs documents ("power of two and >= 9000 + overhead").
        use crate::vpn::buffer_pool::{MAX_PACKET_SIZE, WIREGUARD_OVERHEAD};
        assert!(
            MAX_PACKET_SIZE >= 9000 + WIREGUARD_OVERHEAD,
            "MAX_PACKET_SIZE too small for jumbo frame + WireGuard overhead"
        );
        assert!(
            MAX_PACKET_SIZE.is_power_of_two(),
            "MAX_PACKET_SIZE must be a power of two"
        );
        assert!(
            MAX_PACKET_SIZE <= 1 << 20,
            "Buffer unreasonably large (>1MB)"
        );
    }
}

// ── ConnectionState state machine tests ─────────────────────────

#[cfg(test)]
mod connection_state_tests {
    use super::super::manager::ConnectionState;
    use crate::commands::ipc_error::IpcError;

    fn reconnecting(attempt: u32) -> ConnectionState {
        ConnectionState::Reconnecting {
            attempt,
            last_error: None,
        }
    }

    fn error(message: &str) -> ConnectionState {
        ConnectionState::Error(IpcError::unknown(message))
    }

    #[test]
    fn disconnected_is_not_tunnel_active() {
        assert!(!ConnectionState::Disconnected.is_tunnel_active());
    }

    #[test]
    fn connecting_is_not_tunnel_active() {
        assert!(!ConnectionState::Connecting.is_tunnel_active());
    }

    #[test]
    fn connected_is_tunnel_active() {
        assert!(ConnectionState::Connected.is_tunnel_active());
    }

    #[test]
    fn disconnecting_is_not_tunnel_active() {
        assert!(!ConnectionState::Disconnecting.is_tunnel_active());
    }

    #[test]
    fn reconnecting_is_not_tunnel_active() {
        assert!(!reconnecting(1).is_tunnel_active());
    }

    #[test]
    fn error_is_not_tunnel_active() {
        assert!(!error("test").is_tunnel_active());
    }

    // ── can_connect tests ────────────────────────────────

    #[test]
    fn can_connect_from_disconnected() {
        assert!(ConnectionState::Disconnected.can_connect());
    }

    #[test]
    fn can_connect_from_error() {
        assert!(error("fail").can_connect());
    }

    #[test]
    fn can_connect_from_reconnecting() {
        assert!(reconnecting(3).can_connect());
    }

    /// A live rebuild whose old tunnel is already gone connects from here.
    #[test]
    fn can_connect_from_switching() {
        assert!(ConnectionState::Switching.can_connect());
    }

    #[test]
    fn cannot_connect_from_connecting() {
        assert!(!ConnectionState::Connecting.can_connect());
    }

    #[test]
    fn cannot_connect_from_connected() {
        assert!(!ConnectionState::Connected.can_connect());
    }

    #[test]
    fn cannot_connect_from_disconnecting() {
        assert!(!ConnectionState::Disconnecting.can_connect());
    }

    // ── can_disconnect tests ─────────────────────────────

    #[test]
    fn can_disconnect_from_connected() {
        assert!(ConnectionState::Connected.can_disconnect());
    }

    #[test]
    fn can_disconnect_from_connecting() {
        assert!(ConnectionState::Connecting.can_disconnect());
    }

    #[test]
    fn can_disconnect_from_reconnecting() {
        assert!(reconnecting(1).can_disconnect());
    }

    #[test]
    fn can_disconnect_from_error() {
        assert!(error("err").can_disconnect());
    }

    /// Contract §3.1: Disconnect is valid in every state but the two that are
    /// already there.
    #[test]
    fn can_disconnect_from_switching() {
        assert!(ConnectionState::Switching.can_disconnect());
    }

    #[test]
    fn cannot_disconnect_from_disconnected() {
        assert!(!ConnectionState::Disconnected.can_disconnect());
    }

    #[test]
    fn cannot_disconnect_from_disconnecting() {
        assert!(!ConnectionState::Disconnecting.can_disconnect());
    }

    // ── equality / Debug ─────────────────────────────────

    #[test]
    fn state_equality() {
        assert_eq!(ConnectionState::Disconnected, ConnectionState::Disconnected);
        assert_eq!(ConnectionState::Connected, ConnectionState::Connected);
        assert_ne!(ConnectionState::Disconnected, ConnectionState::Connected);
    }

    #[test]
    fn error_equality_by_message() {
        assert_eq!(error("x"), error("x"));
        assert_ne!(error("a"), error("b"));
    }

    #[test]
    fn reconnecting_equality_by_attempt() {
        assert_eq!(reconnecting(2), reconnecting(2));
        assert_ne!(reconnecting(1), reconnecting(2));
    }

    #[test]
    fn debug_format_includes_state_name() {
        let dbg = format!("{:?}", ConnectionState::Connecting);
        assert!(dbg.contains("Connecting"));

        let dbg_err = format!("{:?}", error("timeout"));
        assert!(dbg_err.contains("Error"));
        assert!(dbg_err.contains("timeout"));
    }

    /// Contract §1: the seven `state` strings, and nothing else.
    #[test]
    fn wire_names_match_the_contract() {
        let names: Vec<&str> = [
            ConnectionState::Disconnected,
            ConnectionState::Connecting,
            ConnectionState::Connected,
            ConnectionState::Disconnecting,
            reconnecting(1),
            ConnectionState::Switching,
            error("x"),
        ]
        .iter()
        .map(ConnectionState::wire_name)
        .collect();
        assert_eq!(
            names,
            [
                "disconnected",
                "connecting",
                "connected",
                "disconnecting",
                "reconnecting",
                "switching",
                "error"
            ]
        );
    }
}

// ── VpnError Display tests ──────────────────────────────────────

#[cfg(test)]
mod vpn_error_tests {
    use super::super::manager::VpnError;

    #[test]
    fn lock_timeout_display() {
        let err = VpnError::LockTimeout("state read lock".into());
        let msg = format!("{}", err);
        assert!(msg.contains("Lock timeout"));
        assert!(msg.contains("state read lock"));
    }

    #[test]
    fn invalid_state_transition_display() {
        let err = VpnError::InvalidStateTransition {
            from: "Disconnected".into(),
            to: "Disconnecting".into(),
        };
        let msg = format!("{}", err);
        assert!(msg.contains("Invalid state transition"));
        assert!(msg.contains("Disconnected"));
        assert!(msg.contains("Disconnecting"));
    }

    #[test]
    fn operation_in_progress_display() {
        let err = VpnError::OperationInProgress;
        let msg = format!("{}", err);
        assert!(msg.contains("already in progress"));
    }

    #[test]
    fn vpn_error_is_error_trait() {
        let err = VpnError::OperationInProgress;
        let _: &dyn std::error::Error = &err;
    }
}

// ── VpnManager async tests ─────────────────────────────────────

#[cfg(test)]
mod vpn_manager_tests {
    use super::super::manager::{ConnectionState, VpnManager};

    #[tokio::test]
    async fn new_manager_starts_disconnected() {
        let mgr = VpnManager::new();
        assert_eq!(mgr.get_state().await, ConnectionState::Disconnected);
    }

    #[tokio::test]
    async fn initial_stats_are_zeroed() {
        let mgr = VpnManager::new();
        let stats = mgr.get_stats().await;
        assert_eq!(stats.bytes_sent, 0);
        assert_eq!(stats.bytes_received, 0);
        assert_eq!(stats.packets_sent, 0);
        assert_eq!(stats.packets_received, 0);
        assert!(stats.latency_ms.is_none());
        assert!(stats.connected_at.is_none());
        assert!(stats.server_id.is_none());
        assert!(stats.key_id.is_none());
        assert!(stats.server_name.is_none());
    }

    #[tokio::test]
    async fn initial_key_id_is_none() {
        let mgr = VpnManager::new();
        assert!(mgr.get_key_id().await.is_none());
    }

    #[tokio::test]
    async fn default_creates_same_as_new() {
        let mgr = VpnManager::default();
        assert_eq!(mgr.get_state().await, ConnectionState::Disconnected);
    }

    #[tokio::test]
    async fn clone_shares_state() {
        let mgr1 = VpnManager::new();
        let mgr2 = mgr1.clone();

        // Both should see the same state
        assert_eq!(mgr1.get_state().await, mgr2.get_state().await);
    }

    #[tokio::test]
    async fn a_new_attempt_supersedes_the_previous_epoch() {
        let mgr = VpnManager::new();
        let first = mgr.begin_attempt();
        mgr.cancel_in_flight();
        assert!(!mgr.is_current(first));
    }

    #[tokio::test]
    async fn update_stats_does_not_crash_without_tunnel() {
        let mgr = VpnManager::new();
        // Should be a no-op when no tunnel is active
        mgr.update_stats().await;
        let stats = mgr.get_stats().await;
        assert_eq!(stats.bytes_sent, 0);
    }
}

// ── Buffer pool constant tests ──────────────────────────────────

#[cfg(test)]
// Clippy flags these as assertions on constants (compile-time folded). That is
// the point: they are regression guards that start failing if the constants
// are ever edited out of spec.
#[allow(clippy::assertions_on_constants)]
mod buffer_pool_tests {
    use super::super::buffer_pool::{MAX_PACKET_SIZE, WIREGUARD_OVERHEAD};

    #[test]
    fn max_packet_size_is_power_of_two() {
        assert!(MAX_PACKET_SIZE.is_power_of_two());
    }

    #[test]
    fn max_packet_size_can_hold_jumbo_frames() {
        // Must accommodate standard + jumbo MTU (9000) + overhead
        assert!(MAX_PACKET_SIZE >= 9000 + WIREGUARD_OVERHEAD);
    }

    #[test]
    fn wireguard_overhead_matches_spec() {
        // WireGuard Transport Data Message overhead:
        // 4 (type) + 4 (receiver) + 8 (nonce) + 16 (AEAD tag) = 32 bytes minimum
        // Plus alignment padding.  The codebase uses 148 which includes padding.
        assert!(
            WIREGUARD_OVERHEAD >= 32,
            "Overhead too small for WireGuard header"
        );
        assert!(WIREGUARD_OVERHEAD <= 256, "Overhead unreasonably large");
    }

    #[test]
    fn standard_mtu_fits_in_max_packet_size() {
        let standard_wireguard_mtu = 1420;
        assert!(standard_wireguard_mtu + WIREGUARD_OVERHEAD <= MAX_PACKET_SIZE);
    }

    /// MR-2116: what keeps boringtun's short-buffer panics (an abort in a
    /// release build) out of reach is constants tied together at compile
    /// time (`buffer_pool.rs`, `wireguard_new.rs`), not literals of their
    /// own. These were four bare 9000s that nothing connected: the unix
    /// receive buffer and the three platforms' MTU caps.
    #[test]
    fn no_receive_buffer_or_mtu_cap_is_a_literal_of_its_own() {
        for (file, source) in [
            ("wireguard_new.rs", include_str!("wireguard_new.rs")),
            ("tunnel.rs", include_str!("tunnel.rs")),
            ("tunnel_linux.rs", include_str!("tunnel_linux.rs")),
            ("tunnel_macos.rs", include_str!("tunnel_macos.rs")),
        ] {
            for line in source.lines().filter(|l| !l.trim_start().starts_with("//")) {
                assert!(!line.contains("[0u8; 9000]"), "{file}: {line}");
                assert!(!line.contains("mtu > 9000"), "{file}: {line}");
            }
            if file != "wireguard_new.rs" {
                assert!(
                    source.contains("let max_mtu = super::buffer_pool::MAX_MTU;"),
                    "{file}: validate_config does not use the shared MAX_MTU"
                );
            }
        }
        assert!(include_str!("wireguard_new.rs")
            .contains("let mut dst = [0u8; MAX_ACCEPTED_DATAGRAM];"));
    }
}

// ── Windows route list tests ────────────────────────────────────

#[cfg(test)]
mod windows_route_tests {
    use super::super::win_routes;

    fn list(cidrs: &[&str]) -> Vec<String> {
        cidrs.iter().map(|cidr| cidr.to_string()).collect()
    }

    /// The lists decide by themselves that both halves are there, whatever
    /// reaches them.
    #[test]
    fn a_route_list_without_both_halves_is_refused() {
        for scope in [
            &[][..],
            &["0.0.0.0/00"],
            &["1.2.3.4/0"],
            &["0.0.0.0/1"],
            &["1.0.0.0/1", "129.0.0.0/1"],
            &["0.0.0.0/1", "128.0.0.0/2", "192.0.0.0/2"],
            &["0.0.0.0/0", "10.0.0.0/33"],
            &["0.0.0.0/0", "10.0.0.0"],
        ] {
            let routes = win_routes::v4(&list(scope));
            assert!(routes.is_err(), "{scope:?}: {routes:?}");
        }
        for scope in [
            &[][..],
            &["::/00"],
            &["2001:db8::1/0"],
            &["8000::/1"],
            &["1::/1", "8001::/1"],
            &["::/0", "fd00::"],
        ] {
            let routes = win_routes::v6(&list(scope));
            assert!(routes.is_err(), "{scope:?}: {routes:?}");
        }

        // The control: the halves as they are, and narrower routes beside
        // them, which are not mandatory.
        let scope = ["0.0.0.0/1", "128.0.0.0/1", "10.0.0.0/8", "172.16.0.0/12"];
        let routes = win_routes::v4(&list(&scope)).unwrap();
        let shown: Vec<String> = routes
            .iter()
            .map(|(network, mask)| {
                let half = win_routes::is_half_v4(network, mask);
                format!("{network} {mask} {half}")
            })
            .collect();
        assert_eq!(
            shown,
            [
                "0.0.0.0 128.0.0.0 true",
                "128.0.0.0 128.0.0.0 true",
                "10.0.0.0 255.0.0.0 false",
                "172.16.0.0 255.240.0.0 false",
            ]
        );
    }

    /// The answer of `route add` is its exit code and what it wrote to stderr.
    #[test]
    fn the_answer_of_a_route_command_is_checked() {
        #[cfg(unix)]
        use std::os::unix::process::ExitStatusExt;
        #[cfg(windows)]
        use std::os::windows::process::ExitStatusExt;
        let added = |code, stdout: &str, stderr: &str| {
            win_routes::route_exe_added(&std::process::Output {
                status: std::process::ExitStatus::from_raw(code),
                stdout: stdout.into(),
                stderr: stderr.into(),
            })
        };
        let failed = "The route addition failed: The object already exists.\r\n";
        let refused = "The requested operation requires elevation.\r\n";
        assert!(added(0, " OK!\r\n", ""));
        assert!(!added(0, "", failed));
        assert!(!added(1, refused, ""));
    }

    /// The loops that add the routes run on Windows only, as an administrator.
    /// This pins that they take these lists and nothing of their own.
    #[test]
    fn the_windows_tunnel_takes_its_routes_from_the_lists() {
        let tunnel = include_str!("tunnel.rs");
        for line in [
            "let routes_to_add = super::win_routes::v4(&self.config.allowed_ips)?;",
            "for (network, mask) in &routes_to_add {",
            "let is_default_split = super::win_routes::is_half_v4(network, mask);",
            "Ok(output) if super::win_routes::route_exe_added(&output) => {",
            "for (dest, prefix_len) in super::win_routes::v6(&self.config.allowed_ips_v6)? {",
        ] {
            assert_eq!(tunnel.matches(line).count(), 1, "{line}");
        }

        // Each IPv6 route is laid and kept on record. The start lifts the IPv6
        // block when this loop is through, so a route left out would be a leak.
        let each_v6 = [
            "for (dest, prefix_len) in super::win_routes::v6(&self.config.allowed_ips_v6)? {",
            "add_route6_native(dest, prefix_len, if_index, 5)?;",
            "record_v6(dest, prefix_len);",
            "}",
        ];
        let lines: Vec<&str> = tunnel.lines().map(str::trim).collect();
        assert!(
            lines.windows(each_v6.len()).any(|part| part == each_v6),
            "an IPv6 route is not laid, or not recorded"
        );
    }
}

// ── AutoReconnect service tests ─────────────────────────────────

#[cfg(test)]
mod auto_reconnect_service_tests {
    use super::super::auto_reconnect::{AutoReconnectService, ReconnectInfo};
    use super::super::manager::VpnManager;
    use crate::api::client::BirdoApi;
    use std::sync::Arc;

    fn create_service() -> AutoReconnectService {
        let mgr = Arc::new(VpnManager::new());
        let api = Arc::new(BirdoApi::new());
        AutoReconnectService::new(mgr, api)
    }

    #[tokio::test]
    async fn clear_last_config_does_not_panic() {
        let service = create_service();
        service.clear_last_config().await;
    }

    #[tokio::test]
    async fn store_last_config_roundtrip() {
        let service = create_service();
        service
            .store_last_config(ReconnectInfo {
                server_id: "server-1".into(),
                server_name: "US East".into(),
                local_network_sharing: false,
                custom_mtu: 1420,
                custom_port: String::new(),
                custom_dns: Some(vec!["1.1.1.1".into()]),
                stealth_mode: true,
                quantum_protection: true,
                dns_filtering: true,
                fallback_reason: None,
                multi_hop: None,
                origin: crate::vpn::relay_retry::SelectionOrigin::User,
            })
            .await;
        assert_eq!(
            service.current_info().await.map(|i| i.server_id),
            Some("server-1".to_string())
        );
        service.clear_last_config().await;
        assert!(service.current_info().await.is_none());
    }
}

// ---------------------------------------------------------------------------
// PR #160 review, nit 3: the unattended re-dial must forward every wire
// property the session was granted — in particular the D18 `dnsFiltering`
// flag on BOTH paths. `request_fresh_response` now posts exactly what these
// two pure builders return, so asserting on them pins the mapping.
// ---------------------------------------------------------------------------
#[cfg(test)]
mod reconnect_request_mapping_tests {
    use super::super::auto_reconnect::{
        reconnect_connect_request, reconnect_multi_hop_request, redial_info_under_gate,
        ReconnectInfo,
    };
    use super::super::manager::MultiHopStatus;

    fn info(dns_filtering: bool, exit: Option<&str>) -> ReconnectInfo {
        ReconnectInfo {
            server_id: "entry-1".into(),
            server_name: "US East".into(),
            local_network_sharing: false,
            custom_mtu: 0,
            custom_port: "auto".into(),
            custom_dns: None,
            stealth_mode: false,
            quantum_protection: false,
            dns_filtering,
            fallback_reason: None,
            multi_hop: exit.map(|exit| MultiHopStatus {
                entry_id: "entry-1".into(),
                entry_name: "Frankfurt".into(),
                exit_id: exit.to_string(),
                exit_name: "Reykjavik".into(),
            }),
            origin: crate::vpn::relay_retry::SelectionOrigin::User,
        }
    }

    #[test]
    fn single_hop_redial_forwards_dns_filtering_as_some_true() {
        let req = reconnect_connect_request(&info(true, None), "dev", "cpk".into(), None, None);
        assert_eq!(req.dns_filtering, Some(true));
        assert_eq!(req.server_node_id.as_deref(), Some("entry-1"));
        assert_eq!(req.client_public_key.as_deref(), Some("cpk"));
    }

    #[test]
    fn single_hop_redial_omits_dns_filtering_when_session_was_unshielded() {
        // Absent, never Some(false): the same rule `client::dns_filtering_flag`
        // applies to a user-initiated connect, so the re-dial body matches.
        let req = reconnect_connect_request(&info(false, None), "dev", "cpk".into(), None, None);
        assert_eq!(req.dns_filtering, None);
    }

    #[test]
    fn multi_hop_redial_forwards_dns_filtering_as_some_true() {
        let req = reconnect_multi_hop_request(
            &info(true, Some("exit-1")),
            "exit-1",
            "dev",
            "cpk",
            None,
            None,
        );
        assert_eq!(req.dns_filtering, Some(true));
        assert_eq!(req.entry_node_id, "entry-1");
        assert_eq!(req.exit_node_id, "exit-1");
    }

    #[test]
    fn multi_hop_redial_omits_dns_filtering_when_session_was_unshielded() {
        let req = reconnect_multi_hop_request(
            &info(false, Some("exit-1")),
            "exit-1",
            "dev",
            "cpk",
            None,
            None,
        );
        assert_eq!(req.dns_filtering, None);
    }

    /// Owner 2026-11-13: a session that asked for BirdoShield re-dials WITHOUT
    /// the flag while the fleet gate is off (it may have gone off mid-session),
    /// on both re-dial paths.
    #[test]
    fn redial_drops_dns_filtering_while_the_fleet_gate_is_off() {
        let single = redial_info_under_gate(&info(true, None), false);
        let req = reconnect_connect_request(&single, "dev", "cpk".into(), None, None);
        assert_eq!(req.dns_filtering, None);

        let multi = redial_info_under_gate(&info(true, Some("exit-1")), false);
        let req = reconnect_multi_hop_request(&multi, "exit-1", "dev", "cpk", None, None);
        assert_eq!(req.dns_filtering, None);
    }

    #[test]
    fn redial_keeps_dns_filtering_while_the_fleet_gate_is_on() {
        let single = redial_info_under_gate(&info(true, None), true);
        let req = reconnect_connect_request(&single, "dev", "cpk".into(), None, None);
        assert_eq!(req.dns_filtering, Some(true));

        let multi = redial_info_under_gate(&info(true, Some("exit-1")), true);
        let req = reconnect_multi_hop_request(&multi, "exit-1", "dev", "cpk", None, None);
        assert_eq!(req.dns_filtering, Some(true));
    }

    /// The gate only ever withholds: it never turns on a flag the session did
    /// not ask for, and it leaves every other property of the session alone.
    #[test]
    fn the_redial_gate_never_adds_dns_filtering_and_touches_nothing_else() {
        let session = info(false, Some("exit-1"));
        let gated = redial_info_under_gate(&session, true);
        assert!(!gated.dns_filtering);
        assert_eq!(gated.server_id, session.server_id);
        assert_eq!(gated.stealth_mode, session.stealth_mode);
        assert_eq!(gated.quantum_protection, session.quantum_protection);
        assert_eq!(gated.fallback_reason, session.fallback_reason);
        assert_eq!(
            gated.multi_hop.as_ref().map(|m| m.exit_id.clone()),
            session.multi_hop.as_ref().map(|m| m.exit_id.clone())
        );
    }

    /// The live re-dial passes the session through the gate before it builds
    /// either body.
    #[test]
    fn the_live_redial_reads_the_fleet_gate() {
        let source = include_str!("auto_reconnect.rs");
        let start = source
            .find("async fn request_fresh_response(")
            .expect("request_fresh_response");
        let body = &source[start..];
        let gate = body
            .find("redial_info_under_gate(info, crate::api::client::dns_filtering_gate_on())")
            .expect("the re-dial gates the session's flag");
        let single = body
            .find("reconnect_connect_request(")
            .expect("single-hop body");
        let multi = body
            .find("reconnect_multi_hop_request(")
            .expect("multi-hop body");
        assert!(gate < single && gate < multi);
    }

    /// The pre-D18 properties the re-dial already forwarded, pinned in the
    /// same place so a future field cannot be dropped from one path only.
    #[test]
    fn redial_forwards_stealth_quantum_and_fallback_grant() {
        let mut i = info(false, None);
        i.stealth_mode = true;
        i.quantum_protection = true;
        i.fallback_reason = Some("handshake_timeout".into());
        let req = reconnect_connect_request(&i, "dev", "cpk".into(), Some("pq".into()), None);
        assert_eq!(req.stealth_mode, Some(true));
        assert_eq!(req.quantum_protection, Some(true));
        assert_eq!(req.fallback_reason.as_deref(), Some("handshake_timeout"));
        assert_eq!(req.pq_client_public_key.as_deref(), Some("pq"));

        let mh = reconnect_multi_hop_request(&i, "exit-1", "dev", "cpk", Some("pq".into()), None);
        assert_eq!(mh.stealth_mode, Some(true));
        assert_eq!(mh.quantum_protection, Some(true));
        // MR-3520: without it the re-dial of a route that runs over the
        // stealth transport goes out direct, on the network that blocks that.
        assert_eq!(mh.fallback_reason.as_deref(), Some("handshake_timeout"));
        assert_eq!(mh.pq_client_public_key.as_deref(), Some("pq"));
    }
}

/// The watch for something else that answers website names while connected.
#[cfg(test)]
mod name_watch_tests {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    use super::super::name_watch::addresses;
    use super::super::name_watch::{
        another_answers, follow, mac_asks_another, resolv_conf_asks_another, resolved_asks_another,
        windows_asks_another, NameRule,
    };
    use std::net::IpAddr;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Duration;
    use tokio::sync::watch;

    fn ours() -> Vec<IpAddr> {
        ["198.51.100.53", "2001:db8::53"]
            .iter()
            .map(|ip| ip.parse().unwrap())
            .collect()
    }

    /// The entry macOS makes of the name servers we write into every service.
    const MAC_OURS: &str = "\
resolver #2
  search domain[0] : home.example
  nameserver[0] : 198.51.100.53
  nameserver[1] : 2001:db8::53
  if_index : 11 (en0)
  flags    : Request A records
  reach    : 0x00000002 (Reachable)
  order    : 200000

";
    /// A second VPN that takes every name.
    const MAC_SECOND: &str = "\
resolver #1
  search domain[0] : net.example
  nameserver[0] : 192.0.2.100
  if_index : 24 (utun5)
  flags    : Supplemental, Request A records
  order    : 101200

";
    /// What always follows, and the home network's entry for one adapter.
    const MAC_REST: &str = "\
resolver #3
  domain   : local
  options  : mdns
  timeout  : 5
  flags    : Request A records
  order    : 300000

DNS configuration (for scoped queries)

resolver #1
  nameserver[0] : 192.0.2.1
  if_index : 11 (en0)
  flags    : Scoped, Request A records
";

    fn mac(entries: &[&str]) -> bool {
        let entries = entries.concat();
        let list = format!("DNS configuration\n\n{entries}{MAC_REST}");
        mac_asks_another(&list, &ours())
    }

    #[test]
    fn mac_a_second_name_service_for_every_name_is_seen() {
        assert!(mac(&[MAC_SECOND, MAC_OURS]));
        // An address may carry its adapter.
        let with_adapter = MAC_SECOND.replace("192.0.2.100", "fe80::1%utun5");
        assert!(mac(&[&with_adapter, MAC_OURS]));
        // Ours in front: macOS asks ours, whatever stands behind it.
        assert!(!mac(&[MAC_OURS, MAC_SECOND]));
        // One of ours beside one that is not: either may be asked.
        assert!(mac(&[&MAC_OURS.replace("2001:db8::53", "192.0.2.100")]));
    }

    #[test]
    fn mac_our_own_name_servers_are_no_other_program() {
        assert!(!mac(&[MAC_OURS]));
        assert!(!mac(&[&MAC_OURS.replace("db8::53", "db8::53%en0")]));
    }

    #[test]
    fn mac_a_name_service_for_its_own_domain_is_not_for_every_name() {
        let own = MAC_SECOND.replace("search domain[0]", "domain  ");
        assert!(!mac(&[&own, MAC_OURS]));
    }

    #[test]
    fn mac_a_list_that_says_nothing_shows_nothing() {
        // Only "local" and the entry for one adapter are left.
        assert!(!mac(&[]));
        for text in ["", "No DNS configuration available\n", "resolver #1\n"] {
            assert!(!mac_asks_another(text, &ours()), "{text:?}");
        }
    }

    #[test]
    fn linux_the_first_name_server_in_the_file_counts() {
        let asks = |text: &str| resolv_conf_asks_another(text, &ours());
        assert!(asks(
            "# another\nnameserver 192.0.2.100\nsearch a.example\n"
        ));
        assert!(asks("nameserver 192.0.2.100\nnameserver 198.51.100.53\n"));
        assert!(!asks("nameserver 198.51.100.53\nnameserver 192.0.2.100\n"));
        assert!(!asks("nameserver 2001:db8::53\n"));
        // Any other program on this computer is another one.
        assert!(asks("nameserver 127.0.0.1\n"));
        // systemd-resolved's own address: its links say who is asked.
        assert!(!asks("nameserver 127.0.0.53\noptions edns0 trust-ad\n"));
        assert!(!asks("nameserver 127.0.0.54\n"));
        for text in ["", "search a.example\n", "nameserver\n", "nameserver x\n"] {
            assert!(!asks(text), "{text:?}");
        }
    }

    #[test]
    fn linux_only_another_tunnel_that_claims_every_name_counts() {
        const SERVERS: &str = "\
Global:
Link 2 (enp3s0): 192.0.2.1
Link 7 (birdo0): 198.51.100.53 2001:db8::53
Link 8 (tun1): 192.0.2.100
Link 9 (tun2):
";
        let tunnel = |link: &str| link != "enp3s0";
        let asks = |claims: &str| resolved_asks_another(claims, SERVERS, "birdo0", tunnel);
        assert!(asks(
            "Global:\nLink 7 (birdo0): ~.\nLink 8 (tun1): ~. a.example\n"
        ));
        assert!(asks("Link 8 (tun1): a.example ~.\n"));
        // Ours, and a home adapter: NetworkManager claims every name for it.
        assert!(!asks("Link 2 (enp3s0): ~.\nLink 7 (birdo0): ~.\n"));
        // Only its own names, or no name server to ask.
        assert!(!asks(
            "Link 7 (birdo0): ~.\nLink 8 (tun1): a.example ~b.example\n"
        ));
        assert!(!asks("Link 7 (birdo0): ~.\nLink 9 (tun2): ~.\n"));
        assert!(!asks(""));
    }

    fn rule(name: &str, servers: &str) -> Vec<NameRule> {
        vec![NameRule {
            names: vec![name.into()],
            servers: servers.into(),
        }]
    }

    #[test]
    fn windows_a_rule_for_every_name_counts() {
        let none = Vec::new();
        let second = rule(".", "192.0.2.100");
        let one_domain = rule(".a.example", "192.0.2.100");
        assert!(windows_asks_another(&none, &second, &ours()));
        assert!(!windows_asks_another(&none, &one_domain, &ours()));
        assert!(!windows_asks_another(&none, &none, &ours()));
        for (servers, another) in [
            ("198.51.100.53;2001:db8::53", false),
            ("198.51.100.53; 192.0.2.100", true),
            ("", false),
        ] {
            let rules = rule(".", servers);
            assert_eq!(windows_asks_another(&none, &rules, &ours()), another);
        }
        // Rules from group policy replace the local ones.
        assert!(windows_asks_another(&second, &none, &ours()));
        assert!(!windows_asks_another(&one_domain, &second, &ours()));
    }

    /// Started once with the app, and a change goes to the window at once.
    #[test]
    fn the_app_starts_the_watch_and_sends_what_it_sees() {
        let main = include_str!("../main.rs").replace('\r', "");
        for line in [
            "vpn::name_watch::run(handle.clone())",
            "changed = names.changed() => changed.is_ok(),",
        ] {
            assert_eq!(main.matches(line).count(), 1, "{line}");
        }
        let status = include_str!("../commands/vpn.rs");
        let field = "connected && crate::vpn::name_watch::answered_elsewhere(),";
        assert_eq!(status.matches(field).count(), 1);
    }

    /// The watch on a clock of its own: a session, and what the system says.
    struct Bench {
        connected: AtomicBool,
        another: AtomicBool,
        looks: AtomicUsize,
        status: watch::Sender<u64>,
        shown: watch::Sender<bool>,
    }

    impl Bench {
        fn start() -> &'static Self {
            let bench: &'static Self = Box::leak(Box::new(Self {
                connected: AtomicBool::new(false),
                another: AtomicBool::new(false),
                looks: AtomicUsize::new(0),
                status: watch::Sender::new(0),
                shown: watch::Sender::new(false),
            }));
            let connected = move || bench.connected.load(Ordering::SeqCst);
            let look = move || async move {
                bench.looks.fetch_add(1, Ordering::SeqCst);
                bench.another.load(Ordering::SeqCst)
            };
            let status = bench.status.subscribe();
            tokio::spawn(follow(status, connected, look, &bench.shown));
            bench
        }

        fn session(&self, connected: bool) {
            self.connected.store(connected, Ordering::SeqCst);
            self.status.send_modify(|seq| *seq += 1);
        }

        fn another(&self, answers: bool) {
            self.another.store(answers, Ordering::SeqCst);
        }

        fn looks(&self) -> usize {
            self.looks.load(Ordering::SeqCst)
        }

        /// Is it shown after so many seconds more?
        async fn after(&self, seconds: u64) -> bool {
            tokio::time::sleep(Duration::from_secs(seconds)).await;
            *self.shown.borrow()
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_second_program_is_shown_within_ten_seconds() {
        let bench = Bench::start();
        bench.another(true);
        assert!(!bench.after(60).await, "not connected");
        assert_eq!(bench.looks(), 0);
        bench.session(true);
        assert!(bench.after(10).await);

        // It sets its name servers a moment after us: still within ten.
        bench.session(false);
        bench.another(false);
        bench.after(1).await;
        bench.session(true);
        bench.after(3).await;
        bench.another(true);
        assert!(bench.after(7).await);
    }

    #[tokio::test(start_paused = true)]
    async fn one_look_that_disagrees_changes_nothing() {
        let bench = Bench::start();
        bench.session(true);
        bench.after(2).await;
        bench.another(true);
        bench.after(2).await; // the look at 3 s
        bench.another(false);
        assert_eq!(bench.looks(), 1);
        assert!(!bench.after(60).await);

        bench.another(true);
        assert!(bench.after(40).await);
        let looks = bench.looks();
        bench.another(false);
        while bench.looks() == looks {
            assert!(bench.after(1).await);
        }
        bench.another(true);
        assert!(bench.after(60).await, "one odd look took it away");
    }

    #[tokio::test(start_paused = true)]
    async fn it_goes_with_the_other_program_and_with_the_session() {
        let bench = Bench::start();
        bench.another(true);
        bench.session(true);
        assert!(bench.after(10).await);
        bench.another(false);
        assert!(!bench.after(40).await);

        bench.another(true);
        assert!(bench.after(40).await);
        bench.session(false);
        assert!(!bench.after(1).await);
        // The next session starts with nothing seen.
        bench.session(true);
        assert!(!bench.after(1).await);
        assert!(bench.after(9).await);
    }

    #[tokio::test(start_paused = true)]
    async fn status_changes_put_no_look_off_and_later_looks_are_few() {
        let bench = Bench::start();
        bench.another(true);
        for _ in 0..10 {
            bench.session(true);
            bench.after(1).await;
        }
        assert!(bench.after(0).await);
        let looks = bench.looks();
        bench.after(300).await;
        let later = bench.looks() - looks;
        assert!((9..=12).contains(&later), "{later} looks in five minutes");
    }

    /// Whether the watch says `expected` of this computer within ten seconds,
    /// with `ours` for the tunnel's name servers.
    async fn says(expected: bool, ours: &[IpAddr]) -> bool {
        for _ in 0..20 {
            if another_answers(ours).await == expected {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        false
    }

    /// On a real Mac: a second name service for every name, added as another VPN
    /// adds one, is seen, and is gone with it.
    #[cfg(target_os = "macos")]
    #[tokio::test]
    #[ignore = "adds a name service to the system; run as root via --ignored (CI does)"]
    async fn this_mac_with_a_second_name_service() {
        const SERVICE: &str = "State:/Network/Service/app.birdo.test/DNS";
        /// What `scutil` prints when `commands` are typed into it.
        fn scutil(args: &[&str], commands: &str) -> String {
            use std::{io::Write, process::Stdio};
            let mut scutil = std::process::Command::new("scutil")
                .args(args)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .expect("scutil");
            let mut input = scutil.stdin.take().expect("its input");
            input.write_all(commands.as_bytes()).expect("its commands");
            drop(input);
            let out = scutil.wait_with_output().expect("its end");
            String::from_utf8_lossy(&out.stdout).into_owned()
        }
        let list = scutil(&["--dns"], "");
        let ours = addresses(list.lines().filter_map(|line| {
            let (key, server) = line.split_once(" : ")?;
            key.trim().starts_with("nameserver[").then_some(server)
        }));

        let before = says(false, &ours).await;
        scutil(
            &[],
            &format!(
                "d.init\n\
                 d.add ServerAddresses * 192.0.2.53\n\
                 d.add SupplementalMatchDomains * \"\"\n\
                 set {SERVICE}\n"
            ),
        );
        let seen = says(true, &ours).await;
        scutil(&[], &format!("remove {SERVICE}\n"));
        let gone = says(false, &ours).await;

        assert!(!ours.is_empty() && before, "nothing was added yet: {list}");
        assert!(seen, "the second name service was not seen");
        assert!(gone, "it is still said to be there");
    }

    /// On a real Linux with systemd-resolved: a second tunnel that claims every
    /// name is seen while it is up, and only then.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "makes a second tunnel; run as root via --ignored (CI does)"]
    async fn this_computer_with_a_second_tunnel() {
        const LINK: &str = "birdotest0";
        /// A tunnel adapter. It goes when the file is closed.
        fn tunnel(name: &str) -> std::fs::File {
            use std::os::fd::AsRawFd;
            const TUNSETIFF: libc::c_ulong = 0x4004_54CA;
            #[repr(C)]
            struct Request {
                name: [u8; libc::IFNAMSIZ],
                flags: libc::c_short,
                rest: [u8; 22],
            }
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open("/dev/net/tun")
                .expect("/dev/net/tun");
            let mut request = Request {
                name: [0; libc::IFNAMSIZ],
                flags: (libc::IFF_TUN | libc::IFF_NO_PI) as libc::c_short,
                rest: [0; 22],
            };
            request.name[..name.len()].copy_from_slice(name.as_bytes());
            // SAFETY: an open file, and a request of the size the kernel reads.
            let made = unsafe { libc::ioctl(file.as_raw_fd(), TUNSETIFF, &mut request) };
            assert_eq!(made, 0, "{}", std::io::Error::last_os_error());
            file
        }
        let run = |program: &str, args: &[&str]| {
            let done = std::process::Command::new(program).args(args).status();
            done.is_ok_and(|status| status.success())
        };
        let file = std::fs::read_to_string("/etc/resolv.conf").expect("resolv.conf");
        let ours = addresses(file.split_whitespace());

        let before = says(false, &ours).await;
        let second = tunnel(LINK);
        // resolved hears of a new adapter a moment later.
        let mut told = false;
        for _ in 0..20 {
            told = run("resolvectl", &["dns", LINK, "192.0.2.53"])
                && run("resolvectl", &["domain", LINK, "~."]);
            if told {
                break;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        let down = another_answers(&ours).await;
        let up = run("ip", &["link", "set", LINK, "up"]);
        let seen = says(true, &ours).await;
        drop(second);
        let gone = says(false, &ours).await;

        assert!(before, "there was no second tunnel yet");
        assert!(told && up, "the second tunnel was not set up");
        assert!(!down, "it was seen before it was up");
        assert!(seen, "it was not seen");
        assert!(gone, "it is still said to be there");
    }

    /// On a real Windows: another program's rule for every name is seen, and is
    /// gone with it. Only on a computer GitHub lends for one job: every program
    /// asks that rule's server while it is there, and a run that is killed in
    /// between leaves it behind.
    #[cfg(target_os = "windows")]
    #[tokio::test]
    async fn this_pc_with_another_programs_rule() {
        if std::env::var("RUNNER_ENVIRONMENT").as_deref() != Ok("github-hosted") {
            return;
        }
        let powershell = |script: &str| {
            let mut cmd = crate::utils::hidden_cmd("powershell");
            cmd.args(["-NoProfile", "-NonInteractive", "-Command", script]);
            crate::utils::output_within(&mut cmd, Duration::from_secs(60))
                .is_ok_and(|done| done.status.success())
        };
        let ours = ours();

        let before = says(false, &ours).await;
        let added = powershell(
            "Add-DnsClientNrptRule -Namespace '.' -NameServers '192.0.2.53' -Comment 'BirdoVPN test'",
        );
        let seen = says(true, &ours).await;
        let removed = powershell(
            "Get-DnsClientNrptRule | Where-Object Comment -eq 'BirdoVPN test' | \
             Remove-DnsClientNrptRule -Force",
        );
        let gone = says(false, &ours).await;

        assert!(before, "there was no rule yet");
        assert!(added && removed, "PowerShell refused");
        assert!(seen, "the rule was not seen");
        assert!(gone, "it is still said to be there");
    }
}
