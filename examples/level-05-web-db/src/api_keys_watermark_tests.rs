use super::*;

#[test]
fn verify_advances_atomic_watermark_after_mac_and_blocks_rollback_resurrection() {
    let mut store = ApiKeyStore::try_new(ApiKeyPepper::new([0xE1; 32])).unwrap();
    let expiring = issue_live(&mut store, "k-exp", "svc", &[0x11; 32], "r", Some(1_100)).unwrap();
    let active = issue_live(&mut store, "k-act", "svc", &[0x22; 32], "r", Some(2_000)).unwrap();

    // Unauthenticated requests at a future timestamp must NOT poison the watermark.
    let forged = format!("sk_live_k-act_{}", base64url_encode(&[0xFF; 32]));
    assert_eq!(
        store.verify(&forged, "r", 9_999),
        Err(ApiKeyError::InvalidKey)
    );
    let unknown = format!("sk_live_k-missing_{}", base64url_encode(&[0xEE; 32]));
    assert_eq!(
        store.verify(&unknown, "r", 9_999),
        Err(ApiKeyError::InvalidKey)
    );
    assert!(store.verify(active.expose_once(), "r", 1_050).is_ok());

    // Authenticated verify at t=1200 rejects the expired key and advances the atomic watermark.
    assert_eq!(
        store.verify(expiring.expose_once(), "r", 1_200),
        Err(ApiKeyError::Expired)
    );
    // Backward clock jump to t=1050 must NOT resurrect the expired key.
    assert_eq!(
        store.verify(expiring.expose_once(), "r", 1_050),
        Err(ApiKeyError::Expired)
    );
    // Still-valid key (expires at 2000) remains accepted at effective_now=1200.
    assert!(store.verify(active.expose_once(), "r", 1_050).is_ok());
}

#[test]
fn rotate_with_grace_advances_watermark_before_returning_expired_or_revoked() {
    let mut store = ApiKeyStore::try_new(ApiKeyPepper::new([0xE2; 32])).unwrap();
    let expiring = issue_live(&mut store, "k-exp", "svc", &[0x31; 32], "r", Some(1_100)).unwrap();

    // rotate_with_grace at t=1200 returns Expired and advances the watermark.
    assert_eq!(
        store
            .rotate_with_grace("k-exp", "k-exp-2", &[0x32; 32], 1_200, 300, Some(5_000))
            .unwrap_err(),
        ApiKeyError::Expired
    );
    // Clock rollback to t=1050 must still reject the expired key.
    assert_eq!(
        store.verify(expiring.expose_once(), "r", 1_050),
        Err(ApiKeyError::Expired)
    );

    // rotate_with_grace on a revoked key at t=1200 also advances watermark before returning Revoked.
    let mut store2 = ApiKeyStore::try_new(ApiKeyPepper::new([0xE3; 32])).unwrap();
    let other = issue_live(&mut store2, "k-other", "svc", &[0x41; 32], "r", Some(1_100)).unwrap();
    issue_live(&mut store2, "k-rev", "svc", &[0x42; 32], "r", Some(5_000)).unwrap();
    store2.revoke("k-rev").unwrap();

    assert_eq!(
        store2
            .rotate_with_grace("k-rev", "k-rev-2", &[0x43; 32], 1_200, 300, Some(5_000))
            .unwrap_err(),
        ApiKeyError::Revoked
    );
    assert_eq!(
        store2.verify(other.expose_once(), "r", 1_050),
        Err(ApiKeyError::Expired)
    );
}
