#![cfg(test)]
#![forbid(unsafe_code)]

use level_05_web_db::api_keys::{
    ApiKeyError, ApiKeyId, ApiKeyPepper, ApiKeyScope, ApiKeyStore, EnvPrefix, OwnerId,
};
use level_05_web_db::sessions::{
    SESSION_ID_ENTROPY_BYTES, SessionCookieConfig, SessionError, SessionStore,
};
use token_primitives::Hs256Key;

fn kid(raw: &str) -> ApiKeyId {
    ApiKeyId::parse(raw).unwrap()
}

fn owner(raw: &str) -> OwnerId {
    OwnerId::parse(raw).unwrap()
}

fn scope(raw: &str) -> ApiKeyScope {
    ApiKeyScope::parse(raw).unwrap()
}

#[test]
fn session_store_reclaims_expired_capacity_on_create_and_rotate_without_manual_prune() {
    let config = SessionCookieConfig::hardened_default(60);
    let mut store = SessionStore::try_with_capacity(Hs256Key::new([0x41; 32]), config, 2).unwrap();
    let t0 = 1_750_000_000;

    let s1 = store
        .create_session("alice", &[0x01; SESSION_ID_ENTROPY_BYTES], t0)
        .unwrap();
    let _s2 = store
        .create_session("bob", &[0x02; SESSION_ID_ENTROPY_BYTES], t0 + 30)
        .unwrap();
    assert_eq!(store.len(), 2);

    // At t0 + 59 both sessions are still live -> RejectOnFull.
    assert_eq!(
        store
            .create_session("carol", &[0x03; SESSION_ID_ENTROPY_BYTES], t0 + 59)
            .unwrap_err(),
        SessionError::CapacityExceeded
    );

    // At t0 + 60, s1 expired; create_session prunes it automatically without prune_expired().
    let s3 = store
        .create_session("carol", &[0x03; SESSION_ID_ENTROPY_BYTES], t0 + 60)
        .unwrap();
    assert_eq!(store.len(), 2);
    assert_eq!(
        store.verify_cookie(s1.cookie_value(), t0 + 60),
        Err(SessionError::UnknownSession)
    );
    assert_eq!(
        store
            .verify_cookie(s3.cookie_value(), t0 + 60)
            .unwrap()
            .subject(),
        "carol"
    );

    // At t0 + 90, s2 expired; rotating s3 prunes s2 automatically and keeps only the rotated session.
    let s3_rot = store
        .rotate_session(
            s3.cookie_value(),
            &[0x04; SESSION_ID_ENTROPY_BYTES],
            t0 + 90,
        )
        .unwrap();
    assert_eq!(store.len(), 1);
    assert_eq!(
        store
            .verify_cookie(s3_rot.cookie_value(), t0 + 90)
            .unwrap()
            .subject(),
        "carol"
    );
}

#[test]
fn session_store_clock_rollback_cannot_resurrect_expired_or_revoked_sessions() {
    let config = SessionCookieConfig::hardened_default(60);
    let mut store = SessionStore::try_with_capacity(Hs256Key::new([0x42; 32]), config, 4).unwrap();
    let t0 = 1_750_000_000;

    let expiring = store
        .create_session("alice", &[0x11; SESSION_ID_ENTROPY_BYTES], t0)
        .unwrap();
    let revoked = store
        .create_session("bob", &[0x22; SESSION_ID_ENTROPY_BYTES], t0)
        .unwrap();
    store.revoke_cookie(revoked.cookie_value()).unwrap();

    // Advance watermark past expiry via create_session at t0 + 70.
    let _later = store
        .create_session("carol", &[0x33; SESSION_ID_ENTROPY_BYTES], t0 + 70)
        .unwrap();

    // Step clock backward to t0 + 10: neither expired nor revoked session can verify.
    assert!(matches!(
        store.verify_cookie(expiring.cookie_value(), t0 + 10),
        Err(SessionError::UnknownSession | SessionError::Expired)
    ));
    assert_eq!(
        store.verify_cookie(revoked.cookie_value(), t0 + 10),
        Err(SessionError::UnknownSession)
    );
}

#[test]
fn api_key_store_reclaims_expired_capacity_on_issue_at_and_rotate_with_grace() {
    let mut store = ApiKeyStore::try_with_capacity(ApiKeyPepper::new([0x51; 32]), 2).unwrap();
    let scopes = [scope("read")];

    let k1 = store
        .issue_at(
            EnvPrefix::Live,
            &kid("k-1"),
            &owner("svc-a"),
            &[0x01; 32],
            &scopes,
            Some(1_100),
            1_000,
        )
        .unwrap();
    let k2 = store
        .issue_at(
            EnvPrefix::Live,
            &kid("k-2"),
            &owner("svc-b"),
            &[0x02; 32],
            &scopes,
            Some(2_000),
            1_000,
        )
        .unwrap();
    assert_eq!(store.len(), 2);

    // At t = 1_050 both keys are live -> RejectOnFull.
    assert_eq!(
        store
            .issue_at(
                EnvPrefix::Live,
                &kid("k-3"),
                &owner("svc-c"),
                &[0x03; 32],
                &scopes,
                Some(3_000),
                1_050,
            )
            .unwrap_err(),
        ApiKeyError::CapacityExceeded
    );

    // At t = 1_100, k-1 expired; issue_at reclaims k-1 without manual prune_expired().
    let k3 = store
        .issue_at(
            EnvPrefix::Live,
            &kid("k-3"),
            &owner("svc-c"),
            &[0x03; 32],
            &scopes,
            Some(1_200),
            1_100,
        )
        .unwrap();
    assert_eq!(store.len(), 2);
    assert_eq!(
        store.verify(k1.expose_once(), "read", 1_100),
        Err(ApiKeyError::InvalidKey)
    );
    assert!(store.verify(k3.expose_once(), "read", 1_150).is_ok());

    // At t = 1_200, k-3 expired; rotate_with_grace on k-2 reclaims k-3 automatically and fits k-4.
    let k4 = store
        .rotate_with_grace("k-2", "k-4", &[0x04; 32], 1_200, 60, Some(5_000))
        .unwrap();
    assert_eq!(store.len(), 2);
    assert!(store.verify(k2.expose_once(), "read", 1_250).is_ok());
    assert!(store.verify(k4.expose_once(), "read", 1_250).is_ok());
}

#[test]
fn api_key_store_clock_rollback_cannot_resurrect_expired_or_revoked_keys() {
    let mut store = ApiKeyStore::try_with_capacity(ApiKeyPepper::new([0x52; 32]), 4).unwrap();
    let scopes = [scope("read")];

    let expiring = store
        .issue_at(
            EnvPrefix::Live,
            &kid("k-exp"),
            &owner("svc"),
            &[0x11; 32],
            &scopes,
            Some(1_100),
            1_000,
        )
        .unwrap();
    let revoked = store
        .issue_at(
            EnvPrefix::Live,
            &kid("k-rev"),
            &owner("svc"),
            &[0x22; 32],
            &scopes,
            Some(5_000),
            1_000,
        )
        .unwrap();
    store.revoke("k-rev").unwrap();

    // Advance watermark to 1_200 via prune_expired.
    assert_eq!(store.prune_expired(1_200), 1);

    // Roll clock back to 1_050: expired key is gone and revoked key remains Revoked.
    assert_eq!(
        store.verify(expiring.expose_once(), "read", 1_050),
        Err(ApiKeyError::InvalidKey)
    );
    assert_eq!(
        store.verify(revoked.expose_once(), "read", 1_050),
        Err(ApiKeyError::Revoked)
    );

    // Even if an unpruned key with expires_at <= watermark were inserted via legacy issue(),
    // verify() checks against the monotonic watermark (1_200) and rejects at rolled-back 1_050.
    let legacy = store
        .issue(
            EnvPrefix::Live,
            &kid("k-legacy"),
            &owner("svc"),
            &[0x33; 32],
            &scopes,
            Some(1_150),
        )
        .unwrap();
    assert_eq!(
        store.verify(legacy.expose_once(), "read", 1_050),
        Err(ApiKeyError::Expired)
    );
}
