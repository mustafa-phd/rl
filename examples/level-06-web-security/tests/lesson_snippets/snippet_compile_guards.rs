use super::*;

#[test]
fn lesson_6_2_extracted_verify_helpers_fail_closed_and_lesson_6_1_appendix_prose() {
    let l62 = read_l06_lesson("02-authorization-idor-and-data-exposure.md");

    let b_auth = extract_l06_rust_block(&l62, "pub mod auth");
    compile_and_run_l06_lib_consumer(
        "compile_guards_l62_auth_verify",
        &b_auth,
        r#"
        use l06_snippet::auth::{Actor, Role};
        assert_eq!(Actor::verify("tok-admin-1").unwrap().ids().2, Role::Admin);
        assert_eq!(Actor::verify("tok-member-2").unwrap().ids().2, Role::Member);
        assert!(Actor::verify("forged-token").is_err());
        "#,
    );

    let b_vault = extract_l06_rust_block(&l62, "pub mod tenant_vault");
    compile_and_run_l06_lib_consumer(
        "compile_guards_l62_tenant_vault_verify",
        &b_vault,
        r#"
        use l06_snippet::tenant_vault::{ISSUER, TenantScoped};
        let adm = ISSUER.verify("tok-admin-1").unwrap();
        assert_eq!(TenantScoped::new(1, 9).access(&adm), Some(&9));
        assert_eq!(TenantScoped::new(2, 9).access(&adm), None);
        assert!(ISSUER.verify("forged-token").is_none());
        "#,
    );

    let l61 = read_l06_lesson("01-authentication-identity-and-ato.md");
    assert!(
        !l61.contains("ومصفوفة `JWT` أعلاه"),
        "Lesson 6.1 appendix intro must not falsely claim JWT matrix was covered above"
    );
}

fn assert_pr1082_l01_to_l05() {
    use authority_primitives::{HostHeader, ValidatedAuthority};
    use level_06_web_security::{
        injection::validate_image_upload,
        protocol::{validate_h2_downgrade_headers, validate_pinned_webhook_target},
    };

    // 1) Lesson 6.1: Appendix delegates to level_06_web_security::auth
    let l01 = read_l06_lesson("01-authentication-identity-and-ato.md");
    let b01 = extract_l06_rust_block(&l01, "level_06_web_security::auth");
    assert!(b01.contains("verify_password") && b01.contains("verify_mfa"));

    // 2) Lesson 6.1b: check_counter uses typed PasskeyStatus (no raw bool)
    let l01b = read_l06_lesson("01b-passkeys-argon2id-and-mfa-hardening.md");
    let b01b = extract_l06_rust_block(&l01b, "enum PasskeyStatus");
    assert!(!b01b.contains("frozen: bool"));
    compile_and_run_l06_std_snippet(
        "l01b_counter_guard",
        &b01b,
        r#"
        let mut st_sync = PasskeyStatus::Active;
        assert_eq!(check_counter(&mut 0, &mut st_sync, 0), Ok(()));
        "#,
    );

    // 3) Lesson 6.4 (Bypass 1): fake 4-byte JPEG rejected via delegated validate_image_upload
    let l04 = read_l06_lesson("04-injection-xss-file-upload-and-parsing.md");
    let b04 = extract_l06_rust_block(&l04, "validate_image_upload");
    assert!(b04.contains("level_06_web_security::injection"));
    assert!(validate_image_upload(&[0xFF, 0xD8, 0xFF, 0xE0], 4096).is_err());

    // 4) Lesson 6.5 (Bypass 2, 3, 4): SSRF pin, +4 chunk size, portless CONNECT & 0x7f000001 + IPv6
    let l05 = read_l06_lesson("05-protocol-ssrf-and-request-smuggling.md");
    let b05_ssrf = extract_l06_rust_block(&l05, "validate_pinned_webhook_target");
    assert!(b05_ssrf.contains("level_06_web_security::protocol"));
    assert!(
        validate_pinned_webhook_target("https://hook.example/cb", "127.0.0.1:443".parse().unwrap())
            .is_err()
    );
    assert!(
        validate_pinned_webhook_target(
            "https://[2606:4700:4700::1111]/cb",
            "[2606:4700:4700::1111]:443".parse().unwrap(),
        )
        .is_ok()
    );

    let b05_chunk = extract_l06_rust_block(&l05, "struct ChunkedBodyIter");
    compile_and_run_l06_std_snippet(
        "l05_chunk_plus4",
        &b05_chunk,
        r#"
        assert!(ChunkedBodyIter::new(b"+4\r\ntest\r\n0\r\n\r\n", 16).next_chunk().is_err());
        "#,
    );
    assert!(ValidatedAuthority::<HostHeader>::parse("0x7f000001").is_err());
    assert!(ValidatedAuthority::<HostHeader>::parse("u@example.com").is_err());
    assert_eq!(
        ValidatedAuthority::<HostHeader>::parse("[2001:db8::1]:443")
            .unwrap()
            .explicit_port(),
        Some(443)
    );
    assert_eq!(
        ValidatedAuthority::<HostHeader>::parse("example.com")
            .unwrap()
            .explicit_port(),
        None
    );
    let b05_h2 = extract_l06_rust_block(&l05, "validate_h2_downgrade_headers");
    assert!(b05_h2.contains("level_06_web_security::protocol"));
    assert!(
        validate_h2_downgrade_headers(
            &[
                (":method", "CONNECT"),
                (":authority", "example.com:443"),
                (":path", "/")
            ],
            0
        )
        .is_err()
    );
}

fn assert_pr1082_l05b_to_l06() {
    use level_06_web_security::protocol::{
        CacheKeyPolicy, CacheKeyRequest, GraphQlGuardPolicy, WebhookVerifier,
        canonicalize_cache_key, check_graphql_budget,
    };

    // 5) Lesson 6.5b (Bypass 5 & 6): cache deception & query canonicalization
    let l05b = read_l06_lesson("05b-cache-poisoning-and-race-conditions.md");
    let b05b_cache = extract_l06_rust_block(&l05b, "canonicalize_cache_key");
    assert!(b05b_cache.contains("level_06_web_security::protocol"));
    let req = CacheKeyRequest {
        method: "GET",
        scheme: "https",
        canonical_host: "app.example",
        path: "/docs/%2e%2e/secret",
        query: None,
        body_len: 0,
        headers: &[],
    };
    let pol = CacheKeyPolicy::untrusted_edge(&[], &["/account"]);
    assert!(canonicalize_cache_key(&req, &pol).is_err());

    let b05b_query = extract_l06_rust_block(&l05b, "fn canonicalize_query_full(");
    compile_and_run_l06_std_snippet(
        "l05b_query_double_enc",
        &b05b_query,
        r#"
        assert!(canonicalize_query_full("/docs", Some("lang=a%2520b"), &["lang"]).is_err());
        "#,
    );

    // 6) Lesson 6.5c (Bypass 7 + MacVerifier body binding)
    let l05c = read_l06_lesson("05c-routing-webhooks-and-graphql-security.md");
    let b05c_gql = extract_l06_rust_block(&l05c, "check_graphql_budget");
    assert!(b05c_gql.contains("check_graphql_budget"));
    let gql_pol = GraphQlGuardPolicy::production()
        .try_with_max_depth(3)
        .unwrap();
    assert!(check_graphql_budget("query { x(a: \"{{{{\") { id } }", &gql_pol).is_ok());

    let b05c_wh = extract_l06_rust_block(&l05c, "WebhookVerifier");
    assert!(b05c_wh.contains("WebhookVerifier::try_with_config"));
    let verifier = WebhookVerifier::try_with_config(vec![0xAB; 32], 300, 4).unwrap();
    assert!(verifier.verify(1000, 1000, "evt_9", b"{}", "bad").is_err());

    // 7) Lesson 6.6 (Bypass 8): /%6detrics route classification
    let l06 = read_l06_lesson("06-infrastructure-dos-and-patch-bypass.md");
    let b06 = extract_l06_rust_block(&l06, "fn classify_route(");
    compile_and_run_l06_std_snippet(
        "l06_classify_route",
        &b06,
        r#"
        assert_eq!(classify_route("/%6detrics"), RouteClass::Internal);
        assert_eq!(classify_route("/metrics%20"), RouteClass::Rejected);
        "#,
    );
}

#[test]
fn lesson_6_pr1082_all_eight_bypass_classes_fail_closed() {
    assert_pr1082_l01_to_l05();
    assert_pr1082_l05b_to_l06();
}

#[test]
fn lesson_5_and_6_1c_encapsulation_invariants_fail_closed() {
    use std::path::Path;

    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let l5_dir = root.join("level-05-web-and-databases");

    // 1) Lesson 5.1b: dispatch enforces Bearer authentication fail-closed
    let l5_01b =
        std::fs::read_to_string(l5_dir.join("01b-grpc-tonic-and-tower-middleware.md")).unwrap();
    assert!(
        !l5_01b.contains("struct AuthenticatedUser(&'static str)"),
        "Lesson 5.1b must not define an unsealed AuthenticatedUser outside mod auth"
    );
    let b5_01b = extract_l06_rust_block(&l5_01b, "fn dispatch(");
    compile_and_run_l06_std_snippet(
        "l5_01b_sealed_auth",
        &b5_01b,
        r#"
        assert_eq!(
            dispatch("/evil/Probe", None, 9),
            Err(DispatchError::UnimplementedMethod)
        );
        assert_eq!(
            dispatch("/level05.Items/GetItem", Some("Bearer bad"), 9),
            Err(DispatchError::Unauthenticated)
        );
        assert_eq!(
            dispatch("/level05.Items/GetItem", Some("Bearer valid-jwt"), 9),
            Ok("owner=alice item=9".to_string())
        );
        "#,
    );

    // 2) Lesson 5.3b: MiniVault private fields (`records`, `max_entries`) must stay sealed inside mod vault
    let l5_03b =
        std::fs::read_to_string(l5_dir.join("03b-api-keys-and-modern-access-methods.md")).unwrap();
    assert!(
        !l5_03b.contains("store.records.insert"),
        "Lesson 5.3b must not bypass MiniVault::issue via direct store.records.insert"
    );
    let b5_03b = extract_l06_rust_block(&l5_03b, "pub struct MiniVault");
    compile_and_run_l06_std_snippet(
        "l5_03b_sealed_vault",
        &b5_03b,
        r#"
        let mut zero = vault::MiniVault::with_capacity(0);
        assert_eq!(zero.issue("z", None), Err(vault::VaultError::CapacityExceeded));

        let mut fresh = vault::MiniVault::with_capacity(1);
        assert_eq!(fresh.issue("a", Some(10)), Ok(()));
        assert_eq!(fresh.issue("a", None), Err(vault::VaultError::DuplicateKeyId));
        assert!(fresh.is_usable("a", 9));
        assert!(!fresh.is_usable("a", 10));
        assert_eq!(fresh.issue("b", None), Err(vault::VaultError::CapacityExceeded));
        assert_eq!(fresh.prune_expired(10), 1);
        assert_eq!(fresh.issue("b", None), Ok(()));
        assert!(fresh.is_usable("b", 100));
        assert!(fresh.revoke("b"));
        assert_eq!(fresh.issue("b", None), Err(vault::VaultError::DuplicateKeyId));
        assert!(!fresh.revoke("missing"));
        assert!(!fresh.is_usable("b", 100));
        "#,
    );
    assert_l06_std_snippet_compile_fails_with_code(
        "l5_03b_bypass_records",
        &b5_03b,
        "let mut v = vault::MiniVault::with_capacity(1); v.records.clear();",
        "E0616",
    );
    assert_l06_std_snippet_compile_fails_with_code(
        "l5_03b_bypass_max_entries",
        &b5_03b,
        "let mut v = vault::MiniVault::with_capacity(1); v.max_entries = 99;",
        "E0616",
    );

    // 3) Lesson 6.1c: DeviceTokenVault enforces RFC 6265 is_valid_cookie_part and delegates RememberMeStore
    let l6_01c = read_l06_lesson("01c-account-recovery-and-enterprise-identity.md");
    let b6_01c = extract_l06_rust_block(&l6_01c, "struct DeviceTokenVault");
    assert!(
        b6_01c.contains("is_valid_cookie_part(")
            && b6_01c.contains("fn rotate_or_revoke(")
            && b6_01c.contains("hash_one("),
        "Lesson 6.1c DeviceTokenVault must enforce is_valid_cookie_part, rotate_or_revoke, and hash internally"
    );
    assert!(
        l6_01c.contains("level_06_web_security::modern_auth::{RememberMeError, RememberMeStore}"),
        "Lesson 6.1c Appendix must delegate remember-me storage to RememberMeStore"
    );
}
