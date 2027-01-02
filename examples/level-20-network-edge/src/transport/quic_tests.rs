use super::*;

#[test]
fn zero_rtt_clock_rollback_blocks_replay_and_enforces_capacity() {
    let peer: SocketAddr = "203.0.113.10:54321".parse().unwrap();
    let mut quic = QuicConnection::with_limits(
        [1; 8],
        peer,
        [0x77; 32],
        true,
        QuicConnectionLimits::default()
            .with_max_streams(4)
            .with_max_stream_pending_bytes(64)
            .with_max_stream_delivered_bytes(64)
            .with_max_total_pending_bytes(128)
            .with_max_zero_rtt_nonces(2),
    );

    // Advance monotonic watermark to 1_000.
    quic.admit_zero_rtt_at(true, [0xA1; 16], 1_000, 10)
        .expect("first 0-RTT nonce admitted");
    assert_eq!(quic.zero_rtt_nonce_count(), 1);

    // Roll clock back to 900 with ttl=10 (raw 900 + 10 <= watermark 1_000).
    // Nonce must still be stored with watermark-derived deadline (1_010).
    quic.admit_zero_rtt_at(true, [0xB2; 16], 900, 10)
        .expect("second 0-RTT nonce admitted under rollback");
    assert_eq!(quic.zero_rtt_nonce_count(), 2);

    // Replaying the rolled-back nonce must be rejected.
    assert_eq!(
        quic.admit_zero_rtt_at(true, [0xB2; 16], 900, 10),
        Err(TransportError::ZeroRttRejected)
    );
    assert_eq!(
        quic.admit_zero_rtt_at(true, [0xB2; 16], 1_005, 10),
        Err(TransportError::ZeroRttRejected)
    );

    // Store is full (max_zero_rtt_nonces = 2): RejectOnFull must hold under rollback.
    assert_eq!(
        quic.admit_zero_rtt_at(true, [0xC3; 16], 850, 5),
        Err(TransportError::ZeroRttRejected)
    );
    assert_eq!(quic.zero_rtt_nonce_count(), 2);

    // Once watermark reaches 1_010, both nonces expire and new admission succeeds.
    assert_eq!(quic.prune_expired_zero_rtt(1_010), 2);
    quic.admit_zero_rtt_at(true, [0xC3; 16], 1_010, 10)
        .expect("admission succeeds after expiry");
    assert_eq!(quic.zero_rtt_nonce_count(), 1);
}

#[test]
fn path_challenge_fails_closed_on_clock_overflow_without_poisoning_clock() {
    let client: SocketAddr = "203.0.113.10:54321".parse().unwrap();
    let cellular: SocketAddr = "198.51.100.44:60000".parse().unwrap();
    let mut quic = QuicConnection::new([1; 8], client, [0x77; 32], true);

    let overflow_mig = quic.initiate_path_challenge(cellular, [0xAA; 8], u64::MAX);
    let overflow_err = quic
        .complete_path_migration(overflow_mig, [1; 8], [0xAA; 8], u64::MAX)
        .unwrap_err();
    assert_eq!(overflow_err.error, TransportError::InvalidPathResponse);
    assert!(overflow_err.pending.is_none());

    // Clock was not poisoned, so a subsequent valid challenge succeeds.
    let valid_mig = quic.initiate_path_challenge(cellular, [0xBB; 8], 1_000);
    let validated = quic
        .complete_path_migration(valid_mig, [1; 8], [0xBB; 8], 1_005)
        .expect("valid migration succeeds after rejected overflow");
    assert_eq!(validated.validated_peer_addr(), cellular);
}
