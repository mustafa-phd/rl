use super::*;

#[test]
fn stateful_egress_firewall_enforces_conntrack_and_default_deny() {
    let ast = ex_guard_kit::ParsedSource::parse(include_str!("zero_trust_security.rs"))
        .expect("zero_trust_security.rs must parse cleanly");
    ast.assert_non_exhaustive("src/zero_trust_security.rs", &["ZeroTrustDrillError"])
        .expect("حارس #[non_exhaustive] على ZeroTrustDrillError");

    let rules = [
        EgressRule {
            dst_network: Ipv4Addr::new(93, 184, 216, 99),
            prefix: PrefixLenV4::new(32).expect("/32"),
            dst_port: 443,
            action: FirewallAction::Deny,
        },
        EgressRule {
            dst_network: Ipv4Addr::new(93, 184, 216, 0),
            prefix: PrefixLenV4::new(24).expect("/24"),
            dst_port: 443,
            action: FirewallAction::Allow,
        },
    ];
    let dst = Ipv4Addr::new(93, 184, 216, 34);
    assert_eq!(
        evaluate_stateful_egress(
            &rules,
            dst,
            443,
            ConntrackPresence::Untracked,
            TcpHandshakeFlags::BareSyn,
        ),
        FirewallAction::Allow
    );
    // Non-SYN ACK outside conntrack is denied
    assert_eq!(
        evaluate_stateful_egress(
            &rules,
            dst,
            443,
            ConntrackPresence::Untracked,
            TcpHandshakeFlags::Ack,
        ),
        FirewallAction::Deny
    );
    // SYN+ACK, FIN/RST, and flagless packets outside conntrack must be denied (prevents session injection)
    for bad_flags in [
        TcpHandshakeFlags::SynAck,
        TcpHandshakeFlags::FinOrRst,
        TcpHandshakeFlags::None,
    ] {
        assert_eq!(
            evaluate_stateful_egress(&rules, dst, 443, ConntrackPresence::Untracked, bad_flags,),
            FirewallAction::Deny
        );
    }
    // Established conntrack entry is allowed
    assert_eq!(
        evaluate_stateful_egress(
            &rules,
            dst,
            443,
            ConntrackPresence::Tracked,
            TcpHandshakeFlags::Ack,
        ),
        FirewallAction::Allow
    );
    // First-match explicit deny rule blocks host .99 even though /24 allows it later
    assert_eq!(
        evaluate_stateful_egress(
            &rules,
            Ipv4Addr::new(93, 184, 216, 99),
            443,
            ConntrackPresence::Untracked,
            TcpHandshakeFlags::BareSyn,
        ),
        FirewallAction::Deny
    );
    // Default-deny for unmatched port
    assert_eq!(
        evaluate_stateful_egress(
            &rules,
            dst,
            22,
            ConntrackPresence::Untracked,
            TcpHandshakeFlags::BareSyn,
        ),
        FirewallAction::Deny
    );
}

#[test]
fn waf_anomaly_scorer_flags_traversal_double_encoding_and_null_bytes() {
    assert_eq!(score_waf_anomaly("/api/v1/items", 256), Ok(0));
    assert_eq!(score_waf_anomaly("/api", 4), Ok(0));
    assert_eq!(
        score_waf_anomaly("/files/%252e%252e/etc/passwd", 256),
        Ok(3)
    );
    assert_eq!(
        score_waf_anomaly("/files/%2e%2e/etc/passwd?q=%25", 256),
        Ok(8)
    );
    assert_eq!(score_waf_anomaly("/files/%2E%2E/etc/passwd", 256), Ok(5));
    assert_eq!(score_waf_anomaly("/files/../etc/passwd", 256), Ok(5));
    // Within-category deduplication: both "../" and "%2e%2e" count once for path traversal (+5)
    assert_eq!(score_waf_anomaly("/files/../%2e%2e/etc/passwd", 256), Ok(5));
    // 3-category sum: traversal (+5) + SQLi (+5) + XSS (+5) = 15
    assert_eq!(
        score_waf_anomaly("/files/../q=1 UNION SELECT <script>", 256),
        Ok(15)
    );
    assert_eq!(score_waf_anomaly("/search?q=1 UNION SELECT 1", 256), Ok(5));
    assert_eq!(
        score_waf_anomaly("/comment?x=<SCRIPT>alert(1)</SCRIPT>", 256),
        Ok(5)
    );
    // Mixed-case evasion payloads must be normalized case-insensitively
    assert_eq!(score_waf_anomaly("/files/%2e%2E/etc/passwd", 256), Ok(5));
    assert_eq!(score_waf_anomaly("/search?q=1 UnIoN SeLeCt 1", 256), Ok(5));
    assert_eq!(
        score_waf_anomaly("/comment?x=<ScRiPt>alert(1)</ScRiPt>", 256),
        Ok(5)
    );
    assert_eq!(
        score_waf_anomaly("/a%00.png", 256),
        Err(ZeroTrustDrillError::MalformedEncoding)
    );
    assert_eq!(
        score_waf_anomaly("/a\0.png", 256),
        Err(ZeroTrustDrillError::MalformedEncoding)
    );
    assert_eq!(
        score_waf_anomaly("abcdef", 4),
        Err(ZeroTrustDrillError::PayloadTooLarge)
    );
    // PayloadTooLarge takes precedence over NUL-byte MalformedEncoding
    assert_eq!(
        score_waf_anomaly("a\0bcdef", 4),
        Err(ZeroTrustDrillError::PayloadTooLarge)
    );
    // Backslash traversal, SQL comment obfuscation, XSS vectors, and malformed percent-encoding
    assert_eq!(score_waf_anomaly("/files/..\\..\\etc\\passwd", 256), Ok(5));
    assert_eq!(
        score_waf_anomaly("/search?q=1+union/**/select+1", 256),
        Ok(5)
    );
    assert_eq!(
        score_waf_anomaly("/search?q=1+union/*bypass*/select+1", 256),
        Ok(5)
    );
    assert_eq!(
        score_waf_anomaly("/search?q=1+UnIoN/*comment*/SeLeCt+1", 256),
        Ok(5)
    );
    assert_eq!(
        score_waf_anomaly("/search?q=1+union   select+1", 256),
        Ok(5)
    );
    assert_eq!(
        score_waf_anomaly("/search?q=1+union\t\tselect+1", 256),
        Ok(5)
    );
    assert_eq!(
        score_waf_anomaly("/search?q=1+union/*a*/ /*b*/select+1", 256),
        Ok(5)
    );
    assert_eq!(
        score_waf_anomaly("/redirect?u=javascript:alert(1)", 256),
        Ok(5)
    );
    assert_eq!(
        score_waf_anomaly("/img?x=<img+onerror=alert(1)>", 256),
        Ok(5)
    );
    for malformed in ["/a%ZZb", "/a%2", "/trailing%"] {
        assert_eq!(
            score_waf_anomaly(malformed, 256),
            Err(ZeroTrustDrillError::MalformedEncoding)
        );
    }
}

#[test]
fn outbound_gateway_blocks_suffixes_and_non_https_ports() {
    let blocked = ["evil.example", "c2.test"];
    assert!(allow_gateway_egress("api.corp.example.", 443, &blocked));
    assert!(!allow_gateway_egress("sub.evil.example", 443, &blocked));
    assert!(!allow_gateway_egress("EVIL.EXAMPLE", 443, &blocked));
    // Trailing-dot DNS FQDNs matching blocked domains must also be blocked
    assert!(!allow_gateway_egress("evil.example.", 443, &blocked));
    assert!(!allow_gateway_egress("sub.evil.example.", 443, &blocked));
    assert!(!allow_gateway_egress("SUB.EVIL.EXAMPLE.", 443, &blocked));
    // Double trailing dots and empty/root domains must be rejected
    assert!(!allow_gateway_egress("c2.evil.example..", 443, &blocked));
    assert!(!allow_gateway_egress("api.corp.example..", 443, &blocked));
    assert!(!allow_gateway_egress("", 443, &blocked));
    assert!(!allow_gateway_egress(".", 443, &blocked));
    // Non-empty leading-dot domains must be rejected
    assert!(!allow_gateway_egress(".api.corp.example", 443, &blocked));
    assert!(!allow_gateway_egress(".evil.example", 443, &blocked));
    // Unnormalized blocklist entries (uppercase / trailing dot) must still block
    let unnormalized = ["EVIL.EXAMPLE.", ".C2.TEST."];
    assert!(!allow_gateway_egress(
        "sub.evil.example",
        443,
        &unnormalized
    ));
    assert!(!allow_gateway_egress("c2.test.", 443, &unnormalized));
    // Empty and dot-only entries in blocked_suffixes must be ignored after trimming
    assert!(allow_gateway_egress(
        "api.corp.example",
        443,
        &["", ".", ".."]
    ));
    assert!(allow_gateway_egress(
        "api.corp.example",
        443,
        &["", ".", "..", "evil.example"]
    ));
    assert!(!allow_gateway_egress(
        "sub.evil.example",
        443,
        &["", ".", "..", "evil.example"]
    ));
    assert!(allow_gateway_egress("notevil.example", 443, &blocked));
    assert!(!allow_gateway_egress("api.corp.example", 80, &blocked));
    // Empty labels, control characters, and RFC 1035 label (63) / name (253) length limits
    assert!(!allow_gateway_egress("api..corp.example", 443, &blocked));
    assert!(!allow_gateway_egress("api.corp\r\n.example", 443, &blocked));
    assert!(!allow_gateway_egress("api.corp\0.example", 443, &blocked));
    assert!(!allow_gateway_egress("api.corp\x1f.example", 443, &blocked));
    let label_63 = format!("{}.example", "a".repeat(63));
    let label_64 = format!("{}.example", "a".repeat(64));
    assert!(allow_gateway_egress(&label_63, 443, &blocked));
    assert!(!allow_gateway_egress(&label_64, 443, &blocked));
    let name_253 = format!(
        "{}.{}.{}.{}",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(61)
    );
    let name_254 = format!(
        "{}.{}.{}.{}",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(62)
    );
    assert_eq!(name_253.len(), 253);
    assert_eq!(name_254.len(), 254);
    assert!(allow_gateway_egress(&name_253, 443, &blocked));
    assert!(!allow_gateway_egress(&name_254, 443, &blocked));
}
