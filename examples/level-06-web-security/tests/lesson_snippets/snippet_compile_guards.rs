use super::*;

#[test]
fn lesson_6_2_verify_helpers_fail_closed_and_lesson_6_1_appendix_prose() {
    use std::path::Path;

    mod auth {
        #[derive(Clone, Copy, PartialEq, Eq, Debug)]
        pub enum Role {
            Member,
            Admin,
        }
        pub struct Actor {
            tid: u64,
            uid: u64,
            role: Role,
        }
        impl Actor {
            pub const fn ids(&self) -> (u64, u64, Role) {
                (self.tid, self.uid, self.role)
            }
            pub fn verify(t: &str) -> Result<Self, &'static str> {
                match t {
                    "a" => Ok(Self {
                        tid: 1,
                        uid: 1,
                        role: Role::Admin,
                    }),
                    "m" => Ok(Self {
                        tid: 1,
                        uid: 10,
                        role: Role::Member,
                    }),
                    _ => Err("invalid token"),
                }
            }
        }
    }
    mod vault {
        pub enum Role {
            Member,
            Admin,
        }
        pub struct Actor {
            tid: u64,
            role: Role,
        }
        pub struct AuthIssuer; // typestate-lint: allow
        impl AuthIssuer {
            pub fn verify(&self, t: &str) -> Option<Actor> {
                let role = match t {
                    "a" => Role::Admin,
                    "m" => Role::Member,
                    _ => return None,
                };
                Some(Actor { tid: 1, role })
            }
        }
        pub struct TenantScoped<T>(u64, T);
        impl<T> TenantScoped<T> {
            pub fn new(t: u64, v: T) -> Self {
                Self(t, v)
            }
            pub fn get(&self, a: &Actor) -> Option<&T> {
                (self.0 == a.tid && matches!(a.role, Role::Admin)).then_some(&self.1)
            }
        }
    }

    assert_eq!(auth::Actor::verify("a").unwrap().ids().2, auth::Role::Admin);
    assert_eq!(
        auth::Actor::verify("m").unwrap().ids().2,
        auth::Role::Member
    );
    assert!(auth::Actor::verify("forged-token").is_err());

    let adm = vault::AuthIssuer.verify("a").unwrap();
    assert_eq!(vault::TenantScoped::new(1, 9).get(&adm), Some(&9));
    assert!(vault::AuthIssuer.verify("forged-token").is_none());

    let level_dir =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../level-06-web-and-application-security");
    let l62 = std::fs::read_to_string(level_dir.join("02-authorization-idor-and-data-exposure.md"))
        .expect("Lesson 6.2 must exist");
    assert!(
        l62.contains("_ => Err(\"invalid token\")")
            && l62.contains("fn verify(&self, t: &str) -> Option<Actor>"),
        "Lesson 6.2 Actor::verify and vault::AuthIssuer::verify must fail closed on unknown tokens"
    );

    let l61 = std::fs::read_to_string(level_dir.join("01-authentication-identity-and-ato.md"))
        .expect("Lesson 6.1 must exist");
    assert!(
        !l61.contains("ومصفوفة `JWT` أعلاه"),
        "Lesson 6.1 appendix intro must not falsely claim JWT matrix was covered above"
    );
}

fn assert_pr1082_l01_to_l05(level_dir: &std::path::Path) {
    use authority_primitives::{HostHeader, ValidatedAuthority};

    // 1) Lesson 6.1: sealed PrimaryVerifier/StepUpVerifier (rejects wrong pw/otp)
    let l01 =
        std::fs::read_to_string(level_dir.join("01-authentication-identity-and-ato.md")).unwrap();
    let b01 = extract_l06_rust_block(&l01, "mod auth_machine");
    compile_and_run_l06_std_snippet(
        "l01_auth_machine",
        &b01,
        r#"
        assert!(login(&V, b"wrong").is_none());
        let s = login(&V, b"s3cr3t").unwrap();
        assert!(!step_up(s, &V, 0));
        "#,
    );

    // 2) Lesson 6.1b: check_counter uses typed PasskeyStatus::Frozen
    let l01b =
        std::fs::read_to_string(level_dir.join("01b-passkeys-argon2id-and-mfa-hardening.md"))
            .unwrap();
    let b01b = extract_l06_rust_block(&l01b, "enum PasskeyStatus");
    assert!(!b01b.contains("frozen: bool"));
    compile_and_run_l06_std_snippet(
        "l01b_counter_guard",
        &b01b,
        r#"
        let mut st_sync = PasskeyStatus::Active;
        assert_eq!(check_counter(&mut 0, &mut st_sync, SyncState::Synced, 0), Ok(()));
        "#,
    );

    // 3) Lesson 6.4 (Bypass 1): fake 4-byte JPEG rejected by validate_upload
    let l04 =
        std::fs::read_to_string(level_dir.join("04-injection-xss-file-upload-and-parsing.md"))
            .unwrap();
    let b04 = extract_l06_rust_block(&l04, "fn validate_upload(");
    compile_and_run_l06_std_snippet(
        "l04_fake_jpeg",
        &b04,
        r#"
        assert!(validate_upload("fake.jpg", &[0xFF, 0xD8, 0xFF, 0xE0], 4096, 25_000_000, |_| Err("no SOF")).is_err());
        "#,
    );

    // 4) Lesson 6.5 (Bypass 2, 3, 4): 127.0.0.1:443 SSRF pin, +4 chunk size, portless CONNECT & 0x7f000001 + IPv6
    let l05 = std::fs::read_to_string(level_dir.join("05-protocol-ssrf-and-request-smuggling.md"))
        .unwrap();
    let b05_ssrf = extract_l06_rust_block(&l05, "fn validate_webhook_target(");
    compile_and_run_l06_std_snippet(
        "l05_ssrf_pin",
        &b05_ssrf,
        r#"
        assert!(validate_webhook_target("hook.example", 443, "127.0.0.1:443".parse().unwrap(), |_| false).is_err());
        assert!(validate_webhook_target(
            "2606:4700:4700::1111",
            443,
            "[2606:4700:4700::1111]:443".parse().unwrap(),
            |_| true,
        ).is_ok());
        "#,
    );
    let b05_chunk = extract_l06_rust_block(&l05, "struct ChunkedBodyIter");
    compile_and_run_l06_std_snippet(
        "l05_chunk_plus4",
        &b05_chunk,
        r#"
        assert!(ChunkedBodyIter(b"+4\r\ntest\r\n0\r\n\r\n", 16).next_chunk().is_err());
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
    let b05_h2 = extract_l06_rust_block(&l05, "fn validate_h2_final(");
    assert!(b05_h2.contains("parse_auth("));
    assert!(b05_h2.contains("meth == \"CONNECT\" && !ap"));
}

fn assert_pr1082_l05b_to_l06(level_dir: &std::path::Path) {
    // 5) Lesson 6.5b (Bypass 5 & 6): cache deception & query canonicalization
    let l05b =
        std::fs::read_to_string(level_dir.join("05b-cache-poisoning-and-race-conditions.md"))
            .unwrap();
    let b05b_cache = extract_l06_rust_block(&l05b, "fn check_cache_deception(");
    compile_and_run_l06_std_snippet(
        "l05b_cache_deception",
        &b05b_cache,
        r#"
        assert!(check_cache_deception("/docs/%2e%2e/secret", |_| Err("traversal")).is_err());
        "#,
    );
    let b05b_query = extract_l06_rust_block(&l05b, "fn canonicalize_query_full(");
    compile_and_run_l06_std_snippet(
        "l05b_query_double_enc",
        &b05b_query,
        r#"
        assert!(canonicalize_query_full("/docs", Some("lang=a%2520b"), &["lang"], |_| Err("double")).is_err());
        "#,
    );

    // 6) Lesson 6.5c (Bypass 7 + MacVerifier body binding): GraphQL string braces & WebhookGuard
    let l05c =
        std::fs::read_to_string(level_dir.join("05c-routing-webhooks-and-graphql-security.md"))
            .unwrap();
    let b05c_gql = extract_l06_rust_block(&l05c, "fn scan_graphql_budget(");
    compile_and_run_l06_std_snippet(
        "l05c_graphql_strings",
        &b05c_gql,
        r#"
        assert_eq!(scan_graphql_budget("query { x(a: \"{{{{\") { id } }", 3), Ok(2));
        "#,
    );
    let b05c_wh = extract_l06_rust_block(&l05c, "fn verify_webhook(");
    compile_and_run_l06_std_snippet(
        "l05c_webhook_body",
        &b05c_wh,
        r#"
        let mut g2 = WebhookGuard(HashMap::new(), 300, 4);
        assert!(g2.verify_webhook(&(), 1000, 1000, "evt_9", b"{}", "bad").is_err());
        "#,
    );

    // 7) Lesson 6.6 (Bypass 8): /%6detrics route classification
    let l06 = std::fs::read_to_string(level_dir.join("06-infrastructure-dos-and-patch-bypass.md"))
        .unwrap();
    let b06 = extract_l06_rust_block(&l06, "fn classify_route(");
    compile_and_run_l06_std_snippet(
        "l06_classify_route",
        &b06,
        r#"
        assert_eq!(classify_route("/%6detrics", |_| Ok("/metrics".into())), Route::Internal);
        assert_eq!(classify_route("/metrics%20", |_| Err("bad")), Route::Rejected);
        "#,
    );
}

#[test]
fn lesson_6_pr1082_all_eight_bypass_classes_fail_closed() {
    let level_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../level-06-web-and-application-security");
    assert_pr1082_l01_to_l05(&level_dir);
    assert_pr1082_l05b_to_l06(&level_dir);
}

#[test]
fn lesson_5_and_6_1c_encapsulation_invariants_fail_closed() {
    use std::path::Path;

    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let l5_dir = root.join("level-05-web-and-databases");
    let l6_dir = root.join("level-06-web-and-application-security");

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
        assert_eq!(dispatch("/level05.Items/GetItem", Some("Bearer bad"), 9), Err("unauthenticated"));
        assert_eq!(
            dispatch("/level05.Items/GetItem", Some("Bearer valid-jwt"), 9),
            Ok("owner=alice item=9".to_string())
        );
        "#,
    );

    // 2) Lesson 5.3b: MiniVault::map must stay private inside mod vault
    let l5_03b =
        std::fs::read_to_string(l5_dir.join("03b-api-keys-and-modern-access-methods.md")).unwrap();
    assert!(
        !l5_03b.contains("store.records.insert"),
        "Lesson 5.3b must not bypass MiniVault::issue via direct store.records.insert"
    );
    let b5_03b = extract_l06_rust_block(&l5_03b, "struct MiniVault");
    assert!(
        b5_03b.contains("mod vault") && b5_03b.contains("pub fn issue("),
        "Lesson 5.3b MiniVault must keep map private inside mod vault behind issue"
    );
    compile_and_run_l06_std_snippet(
        "l5_03b_sealed_vault",
        &b5_03b,
        r#"
        let mut v = vault::MiniVault::with_capacity(1);
        assert_eq!(v.issue("a", Some(10)), Ok(()));
        assert_eq!(v.issue("b", None), Err(vault::KeyErr::CapacityExceeded));
        "#,
    );
    assert_l06_std_snippet_compile_fails(
        "l5_03b_bypass_records",
        &b5_03b,
        r#"
        s.map.clear();
        "#,
    );

    // 3) Lesson 6.1c: rotate_or_revoke enforces RFC 6265 ok_part on &str inputs
    let l6_01c =
        std::fs::read_to_string(l6_dir.join("01c-account-recovery-and-enterprise-identity.md"))
            .unwrap();
    let b6_01c = extract_l06_rust_block(&l6_01c, "fn rotate_or_revoke(");
    assert!(
        b6_01c.contains("if !ok_part(s) || !ok_part(v) || !ok_part(n)")
            && b6_01c.contains("digest(v)"),
        "Lesson 6.1c rotate_or_revoke must accept &str, call ok_part, and hash internally"
    );
    compile_and_run_l06_std_snippet(
        "l6_01c_device_vault",
        &b6_01c,
        r#"
        let mut db = HashMap::from([("sel-1", (7, digest("val-1")))]);
        assert_eq!(rotate_or_revoke(&mut db, "sel-1", "val-1", "bad val"), 1);
        assert_eq!(rotate_or_revoke(&mut db, "sel-1", "val-1", "val-1"), 3);
        assert_eq!(rotate_or_revoke(&mut db, "sel-1", "val-1", "val-2"), 0);
        assert_eq!(rotate_or_revoke(&mut db, "sel-1", "val-1", "val-3"), 2);
        "#,
    );
}
