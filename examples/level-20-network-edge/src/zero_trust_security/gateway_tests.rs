use super::*;

#[test]
fn outbound_gateway_try_new_rejects_oversized_suffixes_and_ports() {
    let oversized_suffixes: Vec<String> = (0..=MAX_BLOCKED_SUFFIXES)
        .map(|i| format!("bad-{i}.example"))
        .collect();
    let err = OutboundGateway::try_new(
        oversized_suffixes.clone(),
        vec![443],
        BoundedRingAuditSink::new(4),
    )
    .unwrap_err();
    assert_eq!(
        err,
        GatewayConfigError::TooManyBlockedSuffixes {
            requested: MAX_BLOCKED_SUFFIXES + 1,
            max: MAX_BLOCKED_SUFFIXES,
        }
    );

    let oversized_ports: Vec<u16> = (0..=(MAX_ALLOWED_PORTS as u16)).collect();
    let port_err = OutboundGateway::try_new(
        vec!["evil.example".to_string()],
        oversized_ports.clone(),
        BoundedRingAuditSink::new(4),
    )
    .unwrap_err();
    assert_eq!(
        port_err,
        GatewayConfigError::TooManyAllowedPorts {
            requested: MAX_ALLOWED_PORTS + 1,
            max: MAX_ALLOWED_PORTS,
        }
    );

    // Infallible `new` also enforces the ceilings without unbounded growth.
    let bounded = OutboundGateway::new(
        oversized_suffixes,
        oversized_ports,
        BoundedRingAuditSink::new(4),
    );
    assert_eq!(bounded.max_blocked_suffixes(), MAX_BLOCKED_SUFFIXES);
    assert_eq!(bounded.max_allowed_ports(), MAX_ALLOWED_PORTS);
    assert!(bounded.blocked_suffix_count() <= MAX_BLOCKED_SUFFIXES);
    assert!(bounded.allowed_port_count() <= MAX_ALLOWED_PORTS);
}

#[test]
fn outbound_gateway_try_new_accepts_valid_policy_and_evaluates_egress() {
    let mut gw = OutboundGateway::try_new(
        vec![".Evil.Example.".to_string()],
        vec![443, 853],
        BoundedRingAuditSink::new(4),
    )
    .expect("within policy ceilings");
    let src = Ipv4Addr::new(10, 0, 0, 5);
    assert!(!gw.evaluate_egress(
        1,
        src,
        "sub.evil.example.",
        443,
        DomainCategory::CorporateAllowed
    ));
    assert!(gw.evaluate_egress(
        2,
        src,
        "api.corp.internal.",
        443,
        DomainCategory::CorporateAllowed
    ));
    assert_eq!(gw.audit_sink().len(), 2);
}
