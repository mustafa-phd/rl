use super::*;

#[test]
fn tls13_downgrade_sentinel_detects_forced_downgrade() {
    let ast = ex_guard_kit::ParsedSource::parse(include_str!("tls_pqc_tunnels.rs"))
        .expect("tls_pqc_tunnels.rs must parse cleanly");
    ast.assert_non_exhaustive("src/tls_pqc_tunnels.rs", &["TlsTunnelDrillError"])
        .expect("حارس #[non_exhaustive] على TlsTunnelDrillError");

    let mut rnd = [0x42u8; 32];
    rnd[24..32].copy_from_slice(&TLS12_SENTINEL);
    assert_eq!(
        check_tls13_downgrade_sentinel(false, &rnd),
        Err(TlsTunnelDrillError::DowngradeDetected)
    );
    assert_eq!(check_tls13_downgrade_sentinel(true, &rnd), Ok(()));
    assert_eq!(check_tls13_downgrade_sentinel(false, &[0x11u8; 32]), Ok(()));
}

#[test]
fn wireguard_cryptokey_lookup_picks_longest_prefix_or_silently_drops() {
    let routes = [
        WgAllowedRoute {
            peer_id: 1,
            network: Ipv4Addr::new(10, 10, 0, 0),
            prefix: PrefixLenV4::new(16).expect("/16"),
        },
        WgAllowedRoute {
            peer_id: 2,
            network: Ipv4Addr::new(10, 10, 8, 0),
            prefix: PrefixLenV4::new(24).expect("/24"),
        },
    ];
    assert_eq!(
        lookup_wireguard_peer(&routes, Ipv4Addr::new(10, 10, 8, 42)),
        Some(2)
    );
    assert_eq!(
        lookup_wireguard_peer(&routes, Ipv4Addr::new(10, 10, 1, 5)),
        Some(1)
    );
    assert_eq!(
        lookup_wireguard_peer(&routes, Ipv4Addr::new(192, 0, 2, 1)),
        None
    );
}

#[test]
fn tunnel_inner_mtu_accounts_for_encapsulation_overhead() {
    assert_eq!(
        compute_tunnel_inner_mtu(1500, TunnelKind::WireGuard),
        Ok(1440)
    );
    assert_eq!(
        compute_tunnel_inner_mtu(1500, TunnelKind::IpsecEspNatT),
        Ok(1422)
    );
    assert_eq!(
        compute_tunnel_inner_mtu(1500, TunnelKind::WarpMasque),
        Ok(1416)
    );
    assert_eq!(
        compute_tunnel_inner_mtu(100, TunnelKind::WarpMasque),
        Err(TlsTunnelDrillError::MtuTooSmall)
    );
}
