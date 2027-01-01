use super::*;

#[test]
fn quic_varint_decodes_rfc9000_vectors_and_rejects_truncated() {
    let ast = ex_guard_kit::ParsedSource::parse(include_str!("transport.rs"))
        .expect("transport.rs must parse cleanly");
    ast.assert_non_exhaustive("src/transport.rs", &["TransportDrillError"])
        .expect("حارس #[non_exhaustive] على TransportDrillError");

    assert_eq!(parse_quic_varint(&[0x25]), Ok((37, 1)));
    assert_eq!(parse_quic_varint(&[0x25, 0xFF, 0xAA]), Ok((37, 1)));
    assert_eq!(parse_quic_varint(&[0x7B, 0xBD]), Ok((15_293, 2)));
    assert_eq!(parse_quic_varint(&[0x7B, 0xBD, 0x99]), Ok((15_293, 2)));
    assert_eq!(
        parse_quic_varint(&[0x9D, 0x7F, 0x3E, 0x7D]),
        Ok((494_878_333, 4))
    );
    // RFC 9000 §A.1 8-byte VarInt vector
    assert_eq!(
        parse_quic_varint(&[0xC2, 0x19, 0x7C, 0x5E, 0xFF, 0x14, 0xE8, 0x8C]),
        Ok((151_288_809_941_952_652, 8))
    );
    assert_eq!(
        parse_quic_varint(&[0x7B]),
        Err(TransportDrillError::InvalidVarInt)
    );
    assert_eq!(
        parse_quic_varint(&[0x9D, 0x7F, 0x3E]),
        Err(TransportDrillError::InvalidVarInt)
    );
    assert_eq!(
        parse_quic_varint(&[0xC2, 0x19, 0x7C, 0x5E, 0xFF, 0x14, 0xE8]),
        Err(TransportDrillError::InvalidVarInt)
    );
    assert_eq!(
        parse_quic_varint(&[]),
        Err(TransportDrillError::InvalidVarInt)
    );
}

#[test]
fn udp_amplification_guard_enforces_mtu_and_three_x_cap() {
    assert_eq!(check_udp_amplification(400, 1200, 1200, 3, false), Ok(()));
    assert_eq!(
        check_udp_amplification(400, 1201, 1500, 3, false),
        Err(TransportDrillError::AmplificationBlocked)
    );
    assert_eq!(
        check_udp_amplification(100, 600, 1200, 3, false),
        Err(TransportDrillError::AmplificationBlocked)
    );
    assert_eq!(check_udp_amplification(100, 600, 1200, 3, true), Ok(()));
    assert_eq!(
        check_udp_amplification(500, 1400, 1200, 3, true),
        Err(TransportDrillError::MtuExceeded)
    );
    // Combined MTU + amplification failure on unvalidated peer: MtuExceeded takes precedence
    assert_eq!(
        check_udp_amplification(100, 1400, 1200, 3, false),
        Err(TransportDrillError::MtuExceeded)
    );
    assert_eq!(
        check_udp_amplification(usize::MAX, 1200, 1200, 3, false),
        Ok(())
    );
}

#[test]
fn quic_zero_rtt_rejects_non_idempotent_replays_and_capacity_exhaustion() {
    let mut seen = MonotonicReplayStore::new(2);
    assert_eq!(
        admit_quic_zero_rtt(false, 10, &mut seen),
        Err(TransportDrillError::ZeroRttRejected)
    );
    // Rejected non-idempotent attempt must not poison seen_nonces
    assert!(seen.is_empty());
    assert_eq!(admit_quic_zero_rtt(true, 10, &mut seen), Ok(()));
    assert_eq!(seen.len(), 1);
    assert_eq!(
        admit_quic_zero_rtt(true, 10, &mut seen),
        Err(TransportDrillError::ZeroRttRejected)
    );
    assert_eq!(admit_quic_zero_rtt(true, 11, &mut seen), Ok(()));
    assert_eq!(seen.len(), 2);
    // Bounded MonotonicReplayStore capacity exhaustion must fail closed without evicting live nonces
    assert_eq!(
        admit_quic_zero_rtt(true, 12, &mut seen),
        Err(TransportDrillError::ZeroRttRejected)
    );
    assert_eq!(seen.len(), 2);
    assert_eq!(
        admit_quic_zero_rtt(true, 10, &mut seen),
        Err(TransportDrillError::ZeroRttRejected)
    );
}
