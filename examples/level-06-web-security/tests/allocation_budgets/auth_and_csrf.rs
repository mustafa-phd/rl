use ed25519_dalek::{Signer, SigningKey};
use level_06_web_security::access::{Actor, AuthIssuer as AccessAuthIssuer, Role};
use level_06_web_security::auth::{AccountPresence, CanonicalEmail, LoginRateLimiter};
use level_06_web_security::csrf::{
    AllowedOriginSet, CorsCredentialsMode, CsrfOutboundNonce, CsrfTokenManager, SecurityHeaders,
    validate_cors_policy_with_mode, validate_origin_or_referer, verify_fetch_metadata_or_origin,
};
use level_06_web_security::modern_auth::{
    AssertionInput, FLAG_UP, FLAG_UV, OAuthMixUpError, OAuthMixUpGuard, PasskeySyncState,
    RememberMeStore, StoredPasskey, UserVerificationRequirement, WebAuthnVerifier,
    build_authenticator_data, compute_rp_id_hash,
};
use level_06_web_security::protocol::{
    ActorContext, ActorRole, AuthIssuer as GraphQlAuthIssuer, IdempotentReservationGuard,
    ReservationOutcome, WebhookError, WebhookVerifier,
};
use rl_alloc_counter::{AllocDelta, assert_exact_allocs, assert_max_allocs, assert_zero_allocs};
use sha2::{Digest, Sha256};

use super::ALLOC;

pub(crate) fn assert_auth_issuers_verify_zero_allocs() {
    let mut access_issuer = AccessAuthIssuer::try_new().unwrap();
    access_issuer
        .register_session("tok-access-hot", (10, 42, Role::Member))
        .unwrap();
    let actor = assert_zero_allocs(&ALLOC, "access::AuthIssuer verification", || {
        Actor::authenticate("tok-access-hot", &access_issuer)
    });
    assert_eq!(actor.unwrap().user_id(), 42);

    let mut gql_issuer = GraphQlAuthIssuer::try_new().unwrap();
    gql_issuer
        .register_session("tok-gql-hot", ("user-hot", ActorRole::Admin))
        .unwrap();
    let actor_ctx = assert_zero_allocs(&ALLOC, "graphql AuthIssuer verification", || {
        ActorContext::authenticate("tok-gql-hot", &gql_issuer)
    });
    assert_eq!(actor_ctx.unwrap().actor_id(), Some("user-hot"));
}

pub(crate) fn assert_webhook_verifier_zero_key_allocs() {
    let verifier = WebhookVerifier::try_with_config(vec![0xABu8; 32], 300, 64).unwrap();
    let base_ts = 1_760_000_000i64;
    let payload = br#"{"event":"invoice.paid"}"#;

    // Warm up HashMap and BinaryHeap tables with 16 nonces, then advance clock past expiry.
    for i in 0..16u64 {
        let nonce = format!("warmup-nonce-{i}");
        let sig = verifier.sign(base_ts, &nonce, payload).unwrap();
        verifier
            .verify(base_ts, base_ts, &nonce, payload, &sig)
            .unwrap();
    }

    let steady_ts = base_ts + 1_000;
    let steady_sig = verifier
        .sign(steady_ts, "steady-nonce-zero-alloc", payload)
        .unwrap();

    let insert_res = assert_zero_allocs(&ALLOC, "WebhookVerifier::verify insert", || {
        verifier.verify(
            steady_ts,
            steady_ts,
            "steady-nonce-zero-alloc",
            payload,
            &steady_sig,
        )
    });
    assert_eq!(insert_res, Ok(()));

    let replay_res = assert_zero_allocs(&ALLOC, "WebhookVerifier::verify replay lookup", || {
        verifier.verify(
            steady_ts,
            steady_ts,
            "steady-nonce-zero-alloc",
            payload,
            &steady_sig,
        )
    });
    assert_eq!(replay_res, Err(WebhookError::ReplayedNonce));
}

pub(crate) fn assert_reservation_guard_zero_key_allocs() {
    let guard = IdempotentReservationGuard::try_with_max_keys(10_000, 16).unwrap();
    for i in 0..16u64 {
        let key = format!("warmup-res-{i}");
        assert!(guard.reserve(&key, 1).is_ok());
    }

    // At full capacity (EvictSoonest), inserting a fresh key evicts oldest without growing tables.
    let insert_res =
        assert_zero_allocs(&ALLOC, "IdempotentReservationGuard::reserve insert", || {
            guard.reserve("steady-res-zero-alloc", 5)
        });
    assert_eq!(
        insert_res,
        Ok(ReservationOutcome::Reserved { remaining: 9_979 })
    );

    let replay_res = assert_zero_allocs(
        &ALLOC,
        "IdempotentReservationGuard::reserve replay lookup",
        || guard.reserve("steady-res-zero-alloc", 5),
    );
    assert_eq!(
        replay_res,
        Ok(ReservationOutcome::Replayed { remaining: 9_979 })
    );
}

pub(crate) fn assert_login_rate_limiter_zero_key_allocs() {
    let mut limiter =
        LoginRateLimiter::try_with_ip_and_account_limits(3, 60, 120, 64, 5, 60, 120, 64).unwrap();
    for i in 0..16u64 {
        let ip = format!("198.51.100.{i}");
        let acct = format!("warmup-{i}@example.com");
        limiter
            .record_login_failure(&ip, &acct, AccountPresence::Existing, 1_000)
            .unwrap();
    }
    limiter.prune_expired(2_000);

    let insert_res = assert_zero_allocs(
        &ALLOC,
        "LoginRateLimiter::record_login_failure insert",
        || {
            limiter.record_login_failure(
                "203.0.113.77",
                "steady@example.com",
                AccountPresence::Existing,
                2_000,
            )
        },
    );
    assert_eq!(insert_res, Ok(()));

    let lookup_res = assert_zero_allocs(
        &ALLOC,
        "LoginRateLimiter::check_login_allowed lookup",
        || {
            limiter.check_login_allowed(
                "203.0.113.77",
                "steady@example.com",
                AccountPresence::Existing,
                2_001,
            )
        },
    );
    assert_eq!(lookup_res, Ok(()));

    // Capacity-retry path on LoginRateLimiter::record_failure: fill account table, let entries
    // expire, then insert a fresh key so `insert_or_return` recovers `LockoutWindowState` after
    // `prune_expired` with zero heap allocations; live-full table fails closed with zero allocs.
    let mut bounded =
        LoginRateLimiter::try_with_ip_and_account_limits(3, 60, 120, 2, 5, 60, 120, 2).unwrap();
    bounded.record_failure("acct-1@example.com", 1_000).unwrap();
    bounded.record_failure("acct-2@example.com", 1_010).unwrap();

    let live_full = assert_zero_allocs(
        &ALLOC,
        "LoginRateLimiter::record_failure (live full fail-closed)",
        || bounded.record_failure("acct-3@example.com", 1_020),
    );
    assert!(live_full.is_err());

    let retry_ok = assert_zero_allocs(
        &ALLOC,
        "LoginRateLimiter::record_failure (capacity retry after prune)",
        || bounded.record_failure("acct-3@example.com", 1_065),
    );
    assert_eq!(retry_ok, Ok(()));
    assert_eq!(bounded.tracked_keys_len(), 2);
}

pub(crate) fn assert_canonical_email_single_allocation_budget() {
    let email = assert_max_allocs(
        &ALLOC,
        "CanonicalEmail::parse valid",
        AllocDelta {
            allocs: 1,
            reallocs: 0,
        },
        || CanonicalEmail::parse("  Alice.Admin+ops@Sub-1.Company.COM  "),
    );
    let email = email.expect("valid email must parse");
    assert_eq!(email.as_str(), "alice.admin+ops@sub-1.company.com");

    let bad = assert_zero_allocs(&ALLOC, "CanonicalEmail::parse rejection", || {
        CanonicalEmail::parse("alice@-invalid.example.com")
    });
    assert!(bad.is_err());
}

pub(crate) fn assert_csrf_and_security_headers_allocation_budgets() {
    let allowed =
        AllowedOriginSet::try_new(&["https://app.example.com", "https://admin.example.com:8443"])
            .unwrap();

    let orig_res = assert_zero_allocs(&ALLOC, "validate_origin_or_referer (Origin)", || {
        validate_origin_or_referer(Some("https://app.example.com"), None, &allowed)
    });
    assert_eq!(orig_res, Ok(()));

    let ref_res = assert_zero_allocs(&ALLOC, "validate_origin_or_referer (Referer)", || {
        validate_origin_or_referer(
            None,
            Some("https://admin.example.com:8443/settings?tab=security#top"),
            &allowed,
        )
    });
    assert_eq!(ref_res, Ok(()));

    let fetch_res = assert_zero_allocs(&ALLOC, "verify_fetch_metadata_or_origin", || {
        verify_fetch_metadata_or_origin(
            "POST",
            Some("none"),
            None,
            Some("https://app.example.com"),
            None,
            &allowed,
        )
    });
    assert_eq!(fetch_res, Ok(()));

    let cors_res = assert_zero_allocs(&ALLOC, "validate_cors_policy_with_mode", || {
        validate_cors_policy_with_mode(
            "https://app.example.com",
            CorsCredentialsMode::AllowCredentials,
        )
    });
    assert_eq!(cors_res, Ok(()));

    const CONST_HEADERS: SecurityHeaders = SecurityHeaders::strict_default();
    let headers = assert_zero_allocs(
        &ALLOC,
        "SecurityHeaders::strict_default",
        SecurityHeaders::strict_default,
    );
    assert_eq!(headers, CONST_HEADERS);
    assert_eq!(headers.as_slice().len(), 4);

    let mgr = CsrfTokenManager::try_new(b"csrf-hmac-master-secret-32-bytes".to_vec()).unwrap();
    let nonce = CsrfOutboundNonce::generate().unwrap();
    let token = assert_exact_allocs(
        &ALLOC,
        "CsrfTokenManager::issue_token_with_nonce",
        AllocDelta {
            allocs: 1,
            reallocs: 0,
        },
        || mgr.issue_token_with_nonce("sess-alloc-budget", nonce),
    );
    let token = token.expect("CSRF token issuance should succeed");
    assert_eq!(token.as_str().len(), 97);
}

pub(crate) fn assert_oauth_mixup_verify_callback_zero_allocs() {
    let mut guard = OAuthMixUpGuard::try_with_capacity(16).unwrap();
    guard
        .start_flow_at(
            "state-zero-alloc",
            "sess-zero-alloc",
            "https://idp.example.com",
            1_000,
            600,
        )
        .unwrap();

    let res = assert_zero_allocs(
        &ALLOC,
        "OAuthMixUpGuard::verify_callback_at success",
        || {
            guard.verify_callback_at(
                "state-zero-alloc",
                "sess-zero-alloc",
                Some("https://idp.example.com"),
                1_005,
            )
        },
    );
    assert_eq!(res.as_deref(), Ok("https://idp.example.com"));

    // Mismatched `iss` rejection (pure verifier & stateful callback) must perform zero heap allocations.
    let pure_err = assert_zero_allocs(&ALLOC, "OAuthMixUpGuard::verify_issuer mismatch", || {
        OAuthMixUpGuard::verify_issuer(
            "https://idp.example.com",
            Some("https://idp-evil.example.com"),
        )
    });
    assert_eq!(
        pure_err,
        Err(OAuthMixUpError::IssuerMismatch {
            expected: "https://idp.example.com".into(),
            received: "https://idp-evil.example.com".into(),
        })
    );

    guard
        .start_flow_at(
            "state-mismatch-zero-alloc",
            "sess-zero-alloc",
            "https://idp.example.com",
            1_000,
            600,
        )
        .unwrap();
    let cb_err = assert_zero_allocs(
        &ALLOC,
        "OAuthMixUpGuard::verify_callback_at issuer mismatch",
        || {
            guard.verify_callback_at(
                "state-mismatch-zero-alloc",
                "sess-zero-alloc",
                Some("https://idp-evil.example.com"),
                1_005,
            )
        },
    );
    assert_eq!(
        cb_err,
        Err(OAuthMixUpError::IssuerMismatch {
            expected: "https://idp.example.com".into(),
            received: "https://idp-evil.example.com".into(),
        })
    );
}

pub(crate) fn assert_remember_me_store_zero_alloc_hot_paths() {
    let mut store = RememberMeStore::try_with_capacity(64).unwrap();
    for i in 0..16u64 {
        let sel = format!("bg-sel-{i}");
        store
            .issue_at(100 + i, &sel, "val-bg", 1_000, 3_600)
            .unwrap();
    }
    store.issue_at(42, "u42-a", "val-a", 1_000, 3_600).unwrap();
    store.issue_at(42, "u42-b", "val-b", 1_000, 3_600).unwrap();

    let count = assert_zero_allocs(&ALLOC, "RememberMeStore::active_sessions_for_user", || {
        store.active_sessions_for_user(42)
    });
    assert_eq!(count, 2);

    let count_at = assert_zero_allocs(
        &ALLOC,
        "RememberMeStore::active_sessions_for_user_at",
        || store.active_sessions_for_user_at(42, 1_500),
    );
    assert_eq!(count_at, 2);

    assert_zero_allocs(&ALLOC, "RememberMeStore::revoke_all_for_user", || {
        store.revoke_all_for_user(42);
    });
    assert_eq!(store.active_sessions_for_user(42), 0);
    assert_eq!(store.len(), 16);

    assert_zero_allocs(
        &ALLOC,
        "RememberMeStore::revoke_all_for_user (absent user)",
        || {
            store.revoke_all_for_user(42);
        },
    );

    let pruned = assert_zero_allocs(&ALLOC, "RememberMeStore::prune_expired", || {
        store.prune_expired(5_000)
    });
    assert_eq!(pruned, 16);
    assert!(store.is_empty());
}

pub(crate) fn assert_webauthn_verify_assertion_zero_allocs() {
    let rp_hash = compute_rp_id_hash("auth.example.com");
    let mut verifier = WebAuthnVerifier::try_new("https://auth.example.com", rp_hash).unwrap();
    let signer = SigningKey::from_bytes(&[0x44u8; 32]);
    let passkey = StoredPasskey::try_new(
        42,
        signer.verifying_key().to_bytes(),
        10,
        PasskeySyncState::DeviceBound,
    )
    .unwrap();
    verifier
        .register_credential("cred-zero-alloc", passkey)
        .unwrap();
    verifier
        .issue_challenge_at(
            "ch-zero-alloc-1",
            42,
            UserVerificationRequirement::Required,
            1_000,
            300,
        )
        .unwrap();

    let auth_data = build_authenticator_data(&rp_hash, FLAG_UP | FLAG_UV, 11);
    let client_data_json = br#"{"type":"webauthn.get","challenge":"ch-zero-alloc-1","origin":"https://auth.example.com"}"#;
    let client_data_hash: [u8; 32] = Sha256::digest(client_data_json).into();
    let mut signed_msg = [0u8; 69];
    signed_msg[..37].copy_from_slice(&auth_data);
    signed_msg[37..].copy_from_slice(&client_data_hash);
    let sig = signer.sign(&signed_msg).to_bytes();

    let input = AssertionInput {
        claimed_user_id: 42,
        credential_id: "cred-zero-alloc",
        origin: "https://auth.example.com",
        rp_id_hash: rp_hash,
        challenge: "ch-zero-alloc-1",
        flags: FLAG_UP | FLAG_UV,
        sign_count: 11,
        authenticator_data: &auth_data,
        client_data_json,
        signature: &sig,
    };

    let res = assert_zero_allocs(
        &ALLOC,
        "WebAuthnVerifier::verify_assertion_at (standard unescaped assertion)",
        || verifier.verify_assertion_at(&input, 1_005),
    );
    assert_eq!(res, Ok(()));
    assert_eq!(verifier.stored_sign_count("cred-zero-alloc"), Some(11));
}
