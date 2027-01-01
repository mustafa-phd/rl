use super::*;
use std::cell::Cell;
use std::collections::{HashMap, HashSet};

#[test]
fn l51_and_l51b_newly_wired_snippets_enforce_idempotency_and_limits() {
    l51_idempotency_charge::run();
    let mut store = l51_idempotency_charge::IdempotencyStore::new();
    assert_eq!(
        l51_idempotency_charge::charge(&mut store, "k1", "50"),
        (201, "ok:$20")
    );
    assert_eq!(
        l51_idempotency_charge::charge(&mut store, "k1", "50"),
        (200, "ok:$20")
    );
    assert_eq!(
        l51_idempotency_charge::charge(&mut store, "k1", "99"),
        (409, "payload mismatch")
    );

    l51b_prefix_layer_try_new::run();
    assert_eq!(
        l51b_prefix_layer_try_new::PrefixLayer::try_new("v2/")
            .unwrap()
            .0,
        "/v2"
    );
    assert_eq!(
        l51b_prefix_layer_try_new::PrefixLayer::try_new("/a\\b").err(),
        Some(l51b_prefix_layer_try_new::PrefixError::InvalidByte)
    );

    l51b_gate_per_route_vs_server::run();
    let mut g = l51b_gate_per_route_vs_server::Gate { active: 0, max: 1 };
    assert_eq!(g.enter(), 1);
    assert_eq!(g.enter(), 0);

    l51b_grpc_limits_const::run();
    let pol = l51b_grpc_limits_const::grpc_limits::new(2048, 8192).unwrap();
    assert_eq!(
        l51b_grpc_limits_const::grpc_limits::limits(&pol),
        (2048, 8192)
    );
    assert_eq!(
        l51b_grpc_limits_const::grpc_limits::new(65 << 20, 8192).err(),
        Some(l51b_grpc_limits_const::grpc_limits::DecodeLimitError::OutOfBounds)
    );
}

#[test]
fn l51c_and_l52_newly_wired_snippets_verify_graphql_and_db_invariants() {
    l51c_fragment_has_cycle::run();
    let acyclic = HashMap::from([("A", &["B"][..]), ("B", &["C"][..])]);
    assert!(!l51c_fragment_has_cycle::has_cycle(
        "A",
        &acyclic,
        &mut HashSet::new(),
        &mut HashSet::new()
    ));
    let cyclic = HashMap::from([("A", &["B"][..]), ("B", &["A"][..])]);
    assert!(l51c_fragment_has_cycle::has_cycle(
        "A",
        &cyclic,
        &mut HashSet::new(),
        &mut HashSet::new()
    ));

    l51c_load_batch_cache::run();
    let db = HashMap::from([(10, "Ali"), (20, "Noor")]);
    let mut cache = HashMap::new();
    let mut queries = 0;
    l51c_load_batch_cache::load_batch(&db, &mut cache, &[10, 20, 10], &mut queries);
    l51c_load_batch_cache::load_batch(&db, &mut cache, &[10, 20], &mut queries);
    assert_eq!(queries, 1);
    assert_eq!(cache.get(&10), Some(&"Ali"));

    l52_pool_and_lock_guards::run();
    let slots = Cell::new(1usize);
    let busy = Cell::new(true);
    {
        let pg = l52_pool_and_lock_guards::PoolGuard {
            active_slots: &slots,
        };
        let lg = l52_pool_and_lock_guards::LockGuard { writer_busy: &busy };
        assert_eq!(pg.active_slots.get(), 1);
        assert!(lg.writer_busy.get());
    }
    assert_eq!(slots.get(), 0);
    assert!(!busy.get());

    l52_acid_write_tx::run();
    let mut committed = Vec::new();
    let mut tx = l52_acid_write_tx::AcidWriteTx {
        committed_rows: &mut committed,
        staged: Vec::new(),
        committed: false,
    };
    tx.stage_row("row-1");
    assert_eq!(tx.staged, vec!["row-1".to_string()]);
    assert!(!tx.committed);
    tx.finalize_commit();
    assert_eq!(committed, vec!["row-1".to_string()]);

    l52_conn_quota::run();
    let mut quota = l52_conn_quota::ConnQuota {
        in_use: 0,
        limit: 1,
    };
    assert_eq!(quota.try_checkout(), Ok(1));
    assert_eq!(
        quota.try_checkout(),
        Err(l52_conn_quota::PoolCheckoutError::PoolExhausted)
    );
}

#[test]
fn l53_and_l53b_newly_wired_snippets_enforce_auth_and_api_key_rules() {
    l53_parse_claims::run();
    assert_eq!(
        l53_parse_claims::parse_claims("4:sara5:admin", 2),
        Ok(vec!["sara", "admin"])
    );
    assert_eq!(
        l53_parse_claims::parse_claims("4:saraX", 1),
        Err(l53_parse_claims::ClaimsParseError::TrailingGarbage)
    );

    assert_eq!(
        l53_revocation_guard::RevocationGuard::try_new(Err(()), "jti-1").err(),
        Some(l53_revocation_guard::RevocationError::RngUnavailable)
    );
    let guard = l53_revocation_guard::RevocationGuard::try_new(Ok([7u8; 32]), "jti-1").unwrap();
    assert_eq!(
        guard.check_revoked("sara", "jti-1"),
        Err(l53_revocation_guard::RevocationError::Revoked)
    );
    assert_eq!(guard.check_revoked("sara", "jti-2"), Ok("sara".to_string()));

    l53_oidc_validation_policy::run();
    let pol = l53_oidc_validation_policy::oidc_policy::OidcValidationPolicy::strict(
        "s", "n", "iss", "aud", 100, 10, 200,
    )
    .unwrap();
    assert!(pol.verify_callback("s", "n", "iss", "aud", 150));
    assert!(!pol.verify_callback("s", "n", "iss", "aud", 400));

    assert_eq!(
        l53_refresh_token_rotation::run_captured(),
        vec!["invalid_token | rotated | reuse_detected_revoked_all"]
    );

    l53b_parse_key_env_prefix::run();
    assert_eq!(
        l53b_parse_key_env_prefix::parse_key("sk_test_k2_abc"),
        Some((l53b_parse_key_env_prefix::EnvPrefix::Test, "k2", "abc"))
    );
    assert_eq!(l53b_parse_key_env_prefix::parse_key("pk_live_k2_abc"), None);

    l53b_rotate_status::run();
    assert_eq!(
        l53b_rotate_status::rotate_status(
            l53b_rotate_status::ApiKeyStatus::Active {
                expires_at_unix: Some(500)
            },
            500,
            60
        ),
        Err(l53b_rotate_status::RotateKeyError::Expired)
    );

    l53b_extract_and_redact_bearer::run();
    assert_eq!(
        l53b_extract_and_redact_bearer::extract_and_redact_bearer("Basic abc", "sk_live"),
        Err(l53b_extract_and_redact_bearer::BearerParseError::MissingBearerPrefix)
    );
    assert_eq!(
        l53b_extract_and_redact_bearer::extract_and_redact_bearer(
            "Bearer sk_live_k1_short",
            "sk_live"
        ),
        Err(l53b_extract_and_redact_bearer::BearerParseError::ShortSecret)
    );
}

#[test]
fn l54_and_l5_adv_newly_wired_snippets_verify_sessions_uploads_and_bounds() {
    l54_cookie_and_session_rotation::run();
    assert_eq!(
        l54_cookie_and_session_rotation::build_set_cookie(""),
        Err(l54_cookie_and_session_rotation::CookieError::EmptyValue)
    );
    assert!(
        l54_cookie_and_session_rotation::build_set_cookie("sess_ok")
            .unwrap()
            .contains("HttpOnly; Secure; SameSite=Lax")
    );

    l54_save_avatar_upload::run();
    assert_eq!(
        l54_save_avatar_upload::save_avatar(Some("ali"), b"not-a-png", "id1"),
        Err(l54_save_avatar_upload::AvatarUploadError::UnsupportedMediaType)
    );
    assert_eq!(
        l54_save_avatar_upload::escape_markup("<a>&b"),
        "&lt;a&gt;&amp;b"
    );

    l54_public_post_and_auth_redaction::run();
    let rec = l54_public_post_and_auth_redaction::UserAuthRecord {
        username: "nadia".to_string(),
        password_hash: "$argon2id$topsecret".to_string(),
    };
    let dbg = format!("{rec:?}");
    assert!(dbg.contains("[REDACTED]"));
    assert!(!dbg.contains("topsecret"));
    assert!(l54_public_post_and_auth_redaction::can_edit_post(
        &l54_public_post_and_auth_redaction::EditScope::OwnOnly {
            author_id: "nadia".to_string()
        },
        "nadia"
    ));

    l5_adv_build_bounded_snapshot::run();
    assert_eq!(
        l5_adv_build_bounded_snapshot::build_bounded_snapshot(&[], 2),
        Err(l5_adv_build_bounded_snapshot::RefreshError::EmptySet)
    );

    l5_adv_try_insert_bounded::run();
    let mut keys = Vec::new();
    assert_eq!(
        l5_adv_try_insert_bounded::try_insert_bounded(&mut keys, 1, "k1"),
        Ok(())
    );
    assert_eq!(
        l5_adv_try_insert_bounded::try_insert_bounded(&mut keys, 1, "k2"),
        Err(l5_adv_try_insert_bounded::BoundedInsertError::CapacityExceeded)
    );
}
