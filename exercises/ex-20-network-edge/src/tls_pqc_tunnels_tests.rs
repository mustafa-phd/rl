use super::*;

#[test]
fn tls13_downgrade_sentinel_detects_forced_downgrade() {
    let ast = ex_guard_kit::ParsedSource::parse(include_str!("tls_pqc_tunnels.rs"))
        .expect("tls_pqc_tunnels.rs must parse cleanly");
    ast.assert_non_exhaustive("src/tls_pqc_tunnels.rs", &["TlsTunnelDrillError"])
        .expect("حارس #[non_exhaustive] على TlsTunnelDrillError");

    let mut rnd12 = [0x42u8; 32];
    rnd12[24..32].copy_from_slice(&TLS12_SENTINEL);
    assert_eq!(
        check_tls13_downgrade_sentinel(TlsVersion::Tls12, &rnd12),
        Err(TlsTunnelDrillError::DowngradeDetected)
    );
    assert_eq!(
        check_tls13_downgrade_sentinel(TlsVersion::Tls11OrOlder, &rnd12),
        Err(TlsTunnelDrillError::DowngradeDetected)
    );
    let tls13_witness = check_tls13_downgrade_sentinel(TlsVersion::Tls13, &rnd12)
        .expect("TLS 1.3 handshake must not be rejected by legacy downgrade sentinel");
    assert_eq!(tls13_witness.negotiated_version(), TlsVersion::Tls13);
    assert_eq!(tls13_witness.establish_once(|ver| ver), TlsVersion::Tls13);

    let mut rnd11 = [0x42u8; 32];
    rnd11[24..32].copy_from_slice(&TLS11_SENTINEL);
    assert_eq!(
        check_tls13_downgrade_sentinel(TlsVersion::Tls11OrOlder, &rnd11),
        Err(TlsTunnelDrillError::DowngradeDetected)
    );
    assert_eq!(
        check_tls13_downgrade_sentinel(TlsVersion::Tls12, &rnd11),
        Err(TlsTunnelDrillError::DowngradeDetected)
    );
    let tls13_from_11 = check_tls13_downgrade_sentinel(TlsVersion::Tls13, &rnd11)
        .expect("TLS 1.3 handshake must succeed");
    assert_eq!(tls13_from_11.negotiated_version(), TlsVersion::Tls13);

    let clean_v12 = check_tls13_downgrade_sentinel(TlsVersion::Tls12, &[0x11u8; 32])
        .expect("clean TLS 1.2 handshake must yield DowngradeCheckedHandshake witness");
    assert_eq!(clean_v12.negotiated_version(), TlsVersion::Tls12);

    // Sentinel bytes in server_random[0..24] must NOT trigger downgrade rejection
    let mut prefix12 = [0x42u8; 32];
    prefix12[0..8].copy_from_slice(&TLS12_SENTINEL);
    assert_eq!(
        check_tls13_downgrade_sentinel(TlsVersion::Tls12, &prefix12)
            .expect("prefix bytes must not trigger downgrade")
            .negotiated_version(),
        TlsVersion::Tls12
    );
    let mut prefix11 = [0x42u8; 32];
    prefix11[16..24].copy_from_slice(&TLS11_SENTINEL);
    assert_eq!(
        check_tls13_downgrade_sentinel(TlsVersion::Tls11OrOlder, &prefix11)
            .expect("prefix bytes must not trigger downgrade")
            .negotiated_version(),
        TlsVersion::Tls11OrOlder
    );

    // Ensure learner's solution uses constant_time_eq for the actual downgrade decision
    // and never compares server_random or downgrade sentinels with short-circuit `==` / `!=`.
    let body = ast
        .fn_body("check_tls13_downgrade_sentinel")
        .expect("check_tls13_downgrade_sentinel body must exist");
    let random_param = body
        .param_names()
        .into_iter()
        .nth(1)
        .unwrap_or_else(|| "server_random".to_string());
    assert!(
        body.contains_reachable_call_in_source(&ast, "constant_time_eq"),
        "يجب مقارنة حراس خفض الإصدار بزمن ثابت عبر `secret_primitives::constant_time_eq`"
    );
    assert!(
        body.has_call_with_tainted_arg(&["constant_time_eq"], &[random_param.as_str()], &[], &[]),
        "يجب تمرير شريحة `server_random` فعليًا إلى `constant_time_eq` وليس استدعاءً شكليًا"
    );
    assert!(
        body.has_call_with_tainted_arg(&["constant_time_eq"], &["TLS12_SENTINEL"], &[], &[])
            && body.has_call_with_tainted_arg(&["constant_time_eq"], &["TLS11_SENTINEL"], &[], &[]),
        "يجب تمرير `TLS12_SENTINEL` و`TLS11_SENTINEL` إلى `constant_time_eq`"
    );
    assert!(
        !body.has_short_circuit_on_tainted_bindings_in_source(
            &ast,
            &[random_param.as_str(), "TLS12_SENTINEL", "TLS11_SENTINEL"],
            &[],
            &[],
            &["constant_time_eq"],
        ),
        "تُحظر مقارنة `server_random` أو حراس خفض الإصدار بـ `==`/`!=` قصير الدائرة"
    );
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

    // Reversed order (/24 before /16) must still pick /24 (peer 2)
    let reversed = [routes[1], routes[0]];
    assert_eq!(
        lookup_wireguard_peer(&reversed, Ipv4Addr::new(10, 10, 8, 42)),
        Some(2)
    );
    assert_eq!(
        lookup_wireguard_peer(&reversed, Ipv4Addr::new(10, 10, 1, 5)),
        Some(1)
    );
    assert_eq!(
        lookup_wireguard_peer(&[], Ipv4Addr::new(10, 10, 8, 42)),
        None
    );
}

#[test]
fn tunnel_inner_mtu_accounts_for_encapsulation_overhead() {
    assert_eq!(
        compute_tunnel_inner_mtu(1500, TunnelKind::WireGuard),
        Ok(1440)
    );
    assert_eq!(compute_tunnel_inner_mtu(128, TunnelKind::WireGuard), Ok(68));
    assert_eq!(
        compute_tunnel_inner_mtu(127, TunnelKind::WireGuard),
        Err(TlsTunnelDrillError::MtuTooSmall)
    );
    assert_eq!(
        compute_tunnel_inner_mtu(1500, TunnelKind::IpsecEspNatT),
        Ok(1422)
    );
    assert_eq!(
        compute_tunnel_inner_mtu(146, TunnelKind::IpsecEspNatT),
        Ok(68)
    );
    assert_eq!(
        compute_tunnel_inner_mtu(145, TunnelKind::IpsecEspNatT),
        Err(TlsTunnelDrillError::MtuTooSmall)
    );
    assert_eq!(
        compute_tunnel_inner_mtu(1500, TunnelKind::WarpMasque),
        Ok(1416)
    );
    assert_eq!(
        compute_tunnel_inner_mtu(152, TunnelKind::WarpMasque),
        Ok(68)
    );
    assert_eq!(
        compute_tunnel_inner_mtu(151, TunnelKind::WarpMasque),
        Err(TlsTunnelDrillError::MtuTooSmall)
    );
    assert_eq!(
        compute_tunnel_inner_mtu(100, TunnelKind::WarpMasque),
        Err(TlsTunnelDrillError::MtuTooSmall)
    );
}
