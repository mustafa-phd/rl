use super::*;

#[test]
fn stateful_egress_firewall_enforces_conntrack_and_default_deny() {
    let ast = ex_guard_kit::ParsedSource::parse(include_str!("zero_trust_security.rs"))
        .expect("zero_trust_security.rs must parse cleanly");
    ast.assert_non_exhaustive("src/zero_trust_security.rs", &["ZeroTrustDrillError"])
        .expect("حارس #[non_exhaustive] على ZeroTrustDrillError");

    let rules = [EgressRule {
        dst_network: Ipv4Addr::new(93, 184, 216, 0),
        prefix: PrefixLenV4::new(24).expect("/24"),
        dst_port: 443,
        allow: true,
    }];
    let dst = Ipv4Addr::new(93, 184, 216, 34);
    assert!(evaluate_stateful_egress(
        &rules, dst, 443, false, true, false
    ));
    assert!(!evaluate_stateful_egress(
        &rules, dst, 443, false, false, true
    ));
    assert!(evaluate_stateful_egress(
        &rules, dst, 443, true, false, true
    ));
    assert!(!evaluate_stateful_egress(
        &rules, dst, 22, false, true, false
    ));
}

#[test]
fn waf_anomaly_scorer_flags_traversal_double_encoding_and_null_bytes() {
    assert_eq!(score_waf_anomaly("/api/v1/items", 256), Ok(0));
    assert_eq!(
        score_waf_anomaly("/files/%252e%252e/etc/passwd", 256),
        Ok(3)
    );
    assert_eq!(
        score_waf_anomaly("/files/%2e%2e/etc/passwd?q=%25", 256),
        Ok(8)
    );
    assert_eq!(score_waf_anomaly("/search?q=1 UNION SELECT 1", 256), Ok(5));
    assert_eq!(
        score_waf_anomaly("/a%00.png", 256),
        Err(ZeroTrustDrillError::MalformedEncoding)
    );
    assert_eq!(
        score_waf_anomaly("abcdef", 4),
        Err(ZeroTrustDrillError::PayloadTooLarge)
    );
}

#[test]
fn outbound_gateway_blocks_suffixes_and_non_https_ports() {
    let blocked = ["evil.example", "c2.test"];
    assert!(allow_gateway_egress("api.corp.example.", 443, &blocked));
    assert!(!allow_gateway_egress("sub.evil.example", 443, &blocked));
    assert!(!allow_gateway_egress("EVIL.EXAMPLE", 443, &blocked));
    assert!(allow_gateway_egress("notevil.example", 443, &blocked));
    assert!(!allow_gateway_egress("api.corp.example", 80, &blocked));
}
