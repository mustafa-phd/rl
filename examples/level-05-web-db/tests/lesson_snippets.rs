#![forbid(unsafe_code)]

//! اختبارات انحدار مترجمة لمقتطفات دروس المستوى 5 المستخرجة حيًّا عبر `rl-snippet-harness`.

use level_05_web_db::{CtDigest32, SecretKeyBytes};
use token_primitives::Hs256Key;

include!(concat!(env!("OUT_DIR"), "/lesson_snippets_gen.rs"));

#[path = "lesson_snippets/external_blocks.rs"]
mod external_blocks;

#[test]
fn l51_extracted_conditional_etag_enforces_strong_if_match_for_writes() {
    use l51_conditional_etag::{conditional_get, conditional_put};

    l51_conditional_etag::run();
    assert_eq!(conditional_get("v3", Some("v3")), 304);
    assert_eq!(conditional_put("v3", Some("W/v3")), 412);
    assert_eq!(conditional_put("v3", Some("v3")), 200);
    assert_eq!(conditional_get("v3", Some("v2")), 200);
    assert_eq!(conditional_put("v3", None), 412);
}

#[test]
fn l51b_extracted_validate_raw_prefix_rejects_traversal_and_control_bytes() {
    use l51b_validate_raw_prefix::{PrefixError, validate_raw_prefix};

    assert_eq!(validate_raw_prefix("/api/v1/items"), Ok(()));
    assert_eq!(
        validate_raw_prefix("/api/../admin"),
        Err(PrefixError::ParentDirSegment)
    );
    assert_eq!(
        validate_raw_prefix("/api/v1?x=1"),
        Err(PrefixError::InvalidByte)
    );
    assert_eq!(
        validate_raw_prefix("/api/v1\r\nX-Injected: 1"),
        Err(PrefixError::InvalidByte)
    );
}

#[test]
fn l51b_extracted_prefix_service_rejects_non_origin_form_without_incrementing_calls() {
    use l51b_prefix_service::PrefixService;

    l51b_prefix_service::run();
    let mut svc = PrefixService {
        prefix: "/api/v1",
        call_count: 1,
    };
    assert_eq!(svc.handle("/items"), Ok(String::from("/api/v1/items")));
    assert_eq!(svc.call_count, 2);
    assert_eq!(svc.handle("http://evil.example"), Err(400));
    assert_eq!(svc.call_count, 2);
}

#[tokio::test]
async fn l51b_ext_tower_router_constructs_bounded_service() {
    use tower::ServiceExt as _;

    let mut svc = l51b_ext_tower_router::build_server_wide_app();
    assert!(svc.ready().await.is_ok());
}

#[test]
fn l51c_extracted_plan_batch_fetch_deduplicates_and_enforces_cap() {
    use l51c_plan_batch_fetch::{BatchPlanError, plan_batch_fetch};

    l51c_plan_batch_fetch::run();
    assert_eq!(plan_batch_fetch(&[], 2), Ok(vec![]));
    assert_eq!(plan_batch_fetch(&[7, 7, 7], 1), Ok(vec![7]));
    assert_eq!(
        plan_batch_fetch(&[7, 8], 1),
        Err(BatchPlanError::LimitExceeded)
    );
}

#[test]
fn l52_extracted_build_filter_binds_positional_placeholders_safely() {
    use l52_build_filter::build_filter;

    l52_build_filter::run();
    let (empty_sql, empty_params) = build_filter(None, None);
    assert_eq!(empty_sql, "");
    assert!(empty_params.is_empty());
    let (sql, params) = build_filter(Some(30), Some("admin' OR '1'='1"));
    assert_eq!(sql, "age >= $1 AND role = $2");
    assert_eq!(
        params,
        vec!["30".to_string(), "admin' OR '1'='1".to_string()]
    );
}

#[tokio::test]
async fn l52_ext_libsql_insert_user_binds_parameterized_sqli_payload_safely() {
    let db = libsql::Builder::new_local(":memory:")
        .build()
        .await
        .expect("in-memory libsql");
    let conn = db.connect().expect("libsql connect");
    conn.execute(
        "CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, role TEXT NOT NULL)",
        (),
    )
    .await
    .expect("create table");

    let payload = "alice'); DROP TABLE users; --";
    let (id, name) = l52_ext_libsql_insert_user::insert_user(&conn, payload)
        .await
        .expect("parameterized insert succeeds");
    assert!(id >= 1);
    assert_eq!(name, payload);
}

#[test]
fn l52_ext_redb_put_user_commits_acid_transaction() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = redb::Database::create(dir.path().join("users.redb")).expect("create redb");
    l52_ext_redb_put_user::put_user(&db, 42, "sara").expect("put_user");

    let read_tx = db.begin_read().expect("begin read");
    let table = read_tx
        .open_table(l52_ext_redb_put_user::USERS_KV)
        .expect("open table");
    assert_eq!(table.get(42).expect("get").unwrap().value(), "sara");
}

#[test]
fn l53_extracted_ct_match_verifies_equal_and_rejects_mismatched_lengths() {
    use l53_ct_match::ct_match;

    l53_ct_match::run();
    let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    assert!(ct_match(challenge, challenge));
    assert!(!ct_match(challenge, "wrong"));
    assert!(!ct_match("abc", "abcd"));
    assert!(!ct_match("abc", "abd"));
}

#[test]
fn l53_ext_token_primitives_claims_signs_and_rejects_expired() {
    l53_ext_token_primitives_claims::demo();
    let key = Hs256Key::new(*b"0123456789abcdef0123456789abcdef");
    let sig = l53_ext_token_primitives_claims::sign_claims(&key, "sara@example.com", 2_000);
    assert!(l53_ext_token_primitives_claims::verify_claims(
        &key,
        &sig,
        "sara@example.com",
        2_000,
        1_500
    ));
    assert!(!l53_ext_token_primitives_claims::verify_claims(
        &key,
        &sig,
        "sara@example.com",
        2_000,
        2_000
    ));
    assert!(!l53_ext_token_primitives_claims::verify_claims(
        &key,
        &sig,
        "mallory@example.com",
        2_000,
        1_500
    ));
}

#[test]
fn l53b_extracted_check_state_prioritizes_revocation_expiry_and_scope() {
    use l53b_check_state::{StateErr, check_state};

    assert_eq!(
        check_state(true, 100, 50, "read", "read"),
        Err(StateErr::Revoked)
    );
    assert_eq!(
        check_state(false, 100, 100, "read", "read"),
        Err(StateErr::Expired)
    );
    assert_eq!(
        check_state(false, 200, 100, "read", "write"),
        Err(StateErr::MissingScope)
    );
    assert_eq!(check_state(false, 200, 100, "write", "write"), Ok(()));
}

#[test]
fn l54_extracted_is_safe_pdf_upload_checks_size_magic_bytes_and_mime() {
    use l54_is_safe_pdf_upload::{PdfUploadError, is_safe_pdf_upload};

    l54_is_safe_pdf_upload::run();
    assert_eq!(
        is_safe_pdf_upload("application/pdf", b"", 1024),
        Err(PdfUploadError::InvalidSize)
    );
    assert_eq!(
        is_safe_pdf_upload("text/plain", b"%PDF-1.7", 1024),
        Err(PdfUploadError::UnsupportedContentType)
    );
}

#[test]
fn l5_adv_extracted_frame_audit_pair_prevents_concatenation_ambiguity() {
    use l5_adv_frame_audit_pair::frame_audit_pair;

    l5_adv_frame_audit_pair::run();
    assert_ne!(frame_audit_pair("ab", "c"), frame_audit_pair("a", "bc"));
    assert_eq!(frame_audit_pair("k1", "s"), "2:k1|1:s");
}

#[test]
fn l5_adv_extracted_stack_label_truncates_utf8_safely_on_stack() {
    use l5_adv_stack_label::StackLabel;

    l5_adv_stack_label::main();
    let exact = StackLabel::from_trunc("alg:none_attack");
    assert_eq!(exact.as_str(), "alg:none_attack");
    let truncated = StackLabel::from_trunc("🦀🦀🦀🦀🦀");
    assert_eq!(truncated.as_str(), "🦀🦀🦀🦀");
}

const L53B_MINI_VAULT_RAW: &str = include_str!(concat!(env!("OUT_DIR"), "/l53b_mini_vault_raw.rs"));

#[test]
fn l51b_and_l53b_encapsulation_invariants_fail_closed() {
    let l5_01b =
        include_str!("../../../level-05-web-and-databases/01b-grpc-tonic-and-tower-middleware.md");
    assert!(
        !l5_01b.contains("struct AuthenticatedUser(&'static str)"),
        "Lesson 5.1b must not define an unsealed AuthenticatedUser outside mod auth"
    );
    l51b_dispatch::run();
    assert_eq!(
        l51b_dispatch::dispatch("/evil/Probe", None, 9),
        Err(l51b_dispatch::DispatchError::UnimplementedMethod)
    );
    assert_eq!(
        l51b_dispatch::dispatch("/level05.Items/GetItem", Some("Bearer bad"), 9),
        Err(l51b_dispatch::DispatchError::Unauthenticated)
    );
    assert_eq!(
        l51b_dispatch::dispatch("/level05.Items/GetItem", Some("Bearer valid-jwt"), 9),
        Ok("owner=alice item=9".to_string())
    );

    let l5_03b = include_str!(
        "../../../level-05-web-and-databases/03b-api-keys-and-modern-access-methods.md"
    );
    assert!(
        !l5_03b.contains("store.records.insert"),
        "Lesson 5.3b must not bypass MiniVault::issue via direct store.records.insert"
    );
    l53b_mini_vault::run();
    {
        use l53b_mini_vault::vault::{MiniVault, VaultError};
        let mut zero = MiniVault::with_capacity(0);
        assert_eq!(zero.issue("z"), Err(VaultError::CapacityExceeded));

        let mut fresh = MiniVault::with_capacity(1);
        assert_eq!(fresh.issue("a"), Ok(()));
        assert_eq!(fresh.issue("a"), Err(VaultError::DuplicateKeyId));
        assert_eq!(fresh.issue("b"), Err(VaultError::CapacityExceeded));
        assert!(fresh.revoke("a"));
        assert_eq!(fresh.issue("a"), Err(VaultError::DuplicateKeyId));
        assert!(!fresh.revoke("missing"));
    }
    l53b_expiry_vault::run();
    {
        use l53b_expiry_vault::expiry_vault::{ExpiryVault, LeaseStatus};
        let mut leases = ExpiryVault::new();
        leases.insert(
            "a",
            LeaseStatus::Active {
                expires_at: Some(10),
            },
        );
        leases.insert("b", LeaseStatus::Active { expires_at: None });
        leases.insert("c", LeaseStatus::Revoked);
        assert!(leases.is_usable("a", 9));
        assert!(!leases.is_usable("a", 10));
        assert!(leases.is_usable("b", 100));
        assert!(!leases.is_usable("c", 100));
        assert_eq!(leases.prune_expired(10), 1);
        assert!(leases.is_usable("b", 100));
        assert!(!leases.is_usable("c", 100));
    }
    rl_snippet_harness::assert_std_snippet_compile_fails(
        "l5_03b_bypass_records",
        L53B_MINI_VAULT_RAW,
        "let mut v = vault::MiniVault::with_capacity(1); v.records.clear();",
        Some("E0616"),
    );
    rl_snippet_harness::assert_std_snippet_compile_fails(
        "l5_03b_bypass_max_entries",
        L53B_MINI_VAULT_RAW,
        "let mut v = vault::MiniVault::with_capacity(1); v.max_entries = 99;",
        Some("E0616"),
    );
}

#[test]
fn l5_companion_crate_parity_and_expanded_snippets() {
    assert_eq!(
        l51_keyset_page::run(),
        (vec![(50, 5), (40, 4)], vec![(30, 3), (20, 2)])
    );
    assert_eq!(
        l51_route_path::run(),
        (
            (200, String::from("ok")),
            (200, String::from("Hello, Nadia!")),
            (404, String::from("not found")),
        )
    );
    assert_eq!(
        l51_record_visit::run(),
        (String::from("Hello, Ali! (visit #3)"), 3)
    );
    assert_eq!(l51_admit::run(), (200, 503));
    assert_eq!(l51_require_json_ct::run(), (true, 415));
    assert_eq!(
        l51b_rewrite_path::run(),
        (Some(String::from("/api/v1/hello?lang=rust")), None)
    );
    assert_eq!(l51b_grpc_status::run(), (true, true));
    assert!(l51b_call_res::run());
    assert_eq!(l51b_run_retries::run(), (2, 3));
    assert_eq!(
        l51b_remaining_attempt_budget::run(),
        (Some(200), Some(50), None)
    );

    assert_eq!(l51c_collect_missing::run(), vec![1, 3]);
    assert_eq!(l51c_dataloader_queries::run(), (11, 2));

    assert_eq!(l52_query_vulnerable::run(), 3);
    assert_eq!(l52_query_parameterized::run(), (0, 1));

    assert_eq!(l53_encode_claims::run(), "20:sara@example.com|ops6:member");
    assert_eq!(l53_is_valid_verifier::run(), (true, false));
    assert_eq!(l53_check_scope::run(), (Err(401), Err(403), Ok(())));

    assert_eq!(l54_validate_upload::run(), (true, true));
    assert_eq!(l54_session_rotation::run(), (None, Some("ali")));

    assert_eq!(l5_adv_can_admit::run(), (true, true));
    assert!(l5_adv_pae::run());

    // Parity with `level_05_web_db` companion crate APIs.
    let key = SecretKeyBytes::new([0xAB; 32]);
    assert_eq!(key.as_bytes().len(), 32);
    let d1 = CtDigest32::new([0x11; 32]);
    let d2 = CtDigest32::new([0x11; 32]);
    assert_eq!(d1, d2);
    assert_ne!(d1, CtDigest32::new([0x22; 32]));
}
