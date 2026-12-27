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
    use level_06_web_security::{
        injection::validate_image_upload,
        protocol::{validate_h2_downgrade_headers, validate_pinned_webhook_target},
    };

    // 1) Lesson 6.1: Appendix 1 delegates to level_06_web_security::auth
    let l01 =
        std::fs::read_to_string(level_dir.join("01-authentication-identity-and-ato.md")).unwrap();
    let b01 = extract_l06_rust_block(&l01, "level_06_web_security::auth");
    assert!(b01.contains("verify_password") && b01.contains("verify_mfa"));

    // 2) Lesson 6.1b: check_counter uses typed PasskeyStatus::Frozen + CounterGuard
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

    // 3) Lesson 6.4 (Bypass 1): fake 4-byte JPEG rejected via delegated validate_image_upload
    let l04 =
        std::fs::read_to_string(level_dir.join("04-injection-xss-file-upload-and-parsing.md"))
            .unwrap();
    let b04 = extract_l06_rust_block(&l04, "validate_image_upload");
    assert!(b04.contains("level_06_web_security::injection"));
    assert!(validate_image_upload(&[0xFF, 0xD8, 0xFF, 0xE0], 4096).is_err());

    // 4) Lesson 6.5 (Bypass 2, 3, 4): 127.0.0.1:443 SSRF pin, +4 chunk size, portless CONNECT & 0x7f000001 + IPv6
    let l05 = std::fs::read_to_string(level_dir.join("05-protocol-ssrf-and-request-smuggling.md"))
        .unwrap();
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

fn assert_pr1082_l05b_to_l06(level_dir: &std::path::Path) {
    use level_06_web_security::protocol::{
        CacheKeyPolicy, CacheKeyRequest, GraphQlGuardPolicy, WebhookVerifier,
        canonicalize_cache_key, check_graphql_budget,
    };

    // 5) Lesson 6.5b (Bypass 5 & 6): cache deception & query canonicalization
    let l05b =
        std::fs::read_to_string(level_dir.join("05b-cache-poisoning-and-race-conditions.md"))
            .unwrap();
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
        assert!(canonicalize_query_full("/docs", Some("lang=a%2520b"), &["lang"], |_| Err("double")).is_err());
        "#,
    );

    // 6) Lesson 6.5c (Bypass 7 + MacVerifier body binding): GraphQL string braces & WebhookVerifier
    let l05c =
        std::fs::read_to_string(level_dir.join("05c-routing-webhooks-and-graphql-security.md"))
            .unwrap();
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

    // 3) Lesson 6.1c: rot enforces RFC 6265 is_cookie_part and Appendix 1 delegates to RememberMeStore
    let l6_01c =
        std::fs::read_to_string(l6_dir.join("01c-account-recovery-and-enterprise-identity.md"))
            .unwrap();
    let b6_01c = extract_l06_rust_block(&l6_01c, "fn rot(");
    assert!(
        b6_01c.contains("is_cookie_part(sel)") && b6_01c.contains("hash_one("),
        "Lesson 6.1c rot must enforce is_cookie_part and hash internally"
    );
    assert!(
        l6_01c.contains("level_06_web_security::modern_auth::{RememberMeError, RememberMeStore}"),
        "Lesson 6.1c Appendix 1 must delegate remember-me storage to RememberMeStore"
    );
}

fn compile_and_run_l06_lib_consumer(tag: &str, lib_snippet: &str, consumer_main: &str) {
    use std::process::Command;
    let dir = std::env::temp_dir().join(format!("rl_l06_lib_{}_{tag}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let lib_src = dir.join("lib.rs");
    let rlib = dir.join("libl06_snippet.rlib");
    let bin_src = dir.join("consumer.rs");
    let bin = dir.join("consumer");
    std::fs::write(&lib_src, lib_snippet).unwrap();
    let lib_out = Command::new("rustc")
        .args([
            "--edition=2024",
            "--crate-type=lib",
            "--crate-name=l06_snippet",
            "-D",
            "warnings",
        ])
        .arg(&lib_src)
        .arg("-o")
        .arg(&rlib)
        .output()
        .expect("rustc must compile lib snippet");
    assert!(
        lib_out.status.success(),
        "rust,lib snippet `{tag}` failed to compile:\n{}",
        String::from_utf8_lossy(&lib_out.stderr)
    );
    let wrapped = format!("fn main() {{\n{consumer_main}\n}}\n");
    std::fs::write(&bin_src, wrapped).unwrap();
    let bin_out = Command::new("rustc")
        .args(["--edition=2024", "-D", "warnings", "--extern"])
        .arg(format!("l06_snippet={}", rlib.display()))
        .arg(&bin_src)
        .arg("-o")
        .arg(&bin)
        .output()
        .expect("rustc must compile external consumer");
    assert!(
        bin_out.status.success(),
        "external consumer for `{tag}` failed to compile:\n{}",
        String::from_utf8_lossy(&bin_out.stderr)
    );
    let run = Command::new(&bin)
        .output()
        .expect("compiled consumer must run");
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        run.status.success(),
        "external consumer for `{tag}` failed at runtime:\n{}",
        String::from_utf8_lossy(&run.stderr)
    );
}

#[test]
fn level_06_audit_query_canonicalization_and_redirect_regressions() {
    use std::path::Path;
    let level_dir =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../level-06-web-and-application-security");

    // 1) Lesson 6.5b: canonicalize_query and canonicalize_query_full re-encode RFC 3986 and omit '?'
    let l05b =
        std::fs::read_to_string(level_dir.join("05b-cache-poisoning-and-race-conditions.md"))
            .unwrap();
    let b_q = extract_l06_rust_block(&l05b, "fn canonicalize_query(");
    let b_q_full = extract_l06_rust_block(&l05b, "fn canonicalize_query_full(");
    let decode_helper = r#"
        fn dec_once(s: &str) -> Result<String, &'static str> {
            let (b, mut out, mut i) = (s.as_bytes(), Vec::with_capacity(s.len()), 0);
            while i < b.len() {
                if b[i] == b'%' {
                    let h = s.get(i + 1..i + 3).ok_or("hex")?;
                    out.push(u8::from_str_radix(h, 16).map_err(|_| "hex")?);
                    i += 3;
                } else {
                    out.push(b[i]);
                    i += 1;
                }
            }
            String::from_utf8(out).map_err(|_| "utf8")
        }
    "#;
    compile_and_run_l06_std_snippet(
        "audit_l05b_canonicalize_query",
        &b_q,
        &format!(
            r#"
            {decode_helper}
            let encoded = canonicalize_query("/d", Some("a=1%26b%3D2"), &["a"], dec_once).unwrap();
            let split = canonicalize_query("/d", Some("a=1&b=2"), &["a", "b"], dec_once).unwrap();
            assert_eq!(encoded, "/d?a=1%26b%3D2");
            assert_ne!(encoded, split);
            assert_eq!(canonicalize_query("/d", Some("utm=1"), &["a"], dec_once).unwrap(), "/d");
            assert_eq!(canonicalize_query("/d", None, &["a"], dec_once).unwrap(), "/d");
            assert!(canonicalize_query("/d", Some("a=1&a=2"), &["a"], dec_once).is_err());
            "#
        ),
    );
    compile_and_run_l06_std_snippet(
        "audit_l05b_canonicalize_query_full",
        &b_q_full,
        &format!(
            r#"
            {decode_helper}
            let encoded = canonicalize_query_full("/d", Some("a=1%26b%3D2"), &["a"], dec_once).unwrap();
            let split = canonicalize_query_full("/d", Some("a=1&b=2"), &["a", "b"], dec_once).unwrap();
            assert_eq!(encoded, "/d?a=1%26b%3D2");
            assert_ne!(encoded, split);
            assert_eq!(canonicalize_query_full("/d", Some("utm=1"), &["a"], dec_once).unwrap(), "/d");
            assert_eq!(canonicalize_query_full("/d", None, &["a"], dec_once).unwrap(), "/d");
            "#
        ),
    );

    // 2) Lesson 6.5c: recursive 4-layer safe_relative_redirect
    let l05c =
        std::fs::read_to_string(level_dir.join("05c-routing-webhooks-and-graphql-security.md"))
            .unwrap();
    let b_redir = extract_l06_rust_block(&l05c, "fn safe_relative_redirect(");
    compile_and_run_l06_std_snippet(
        "audit_l05c_safe_relative_redirect",
        &b_redir,
        r#"
        fn dec_layer(s: &str) -> Option<(String, bool)> {
            let (b, mut out, mut ch, mut i) = (s.as_bytes(), Vec::with_capacity(s.len()), false, 0);
            while i < b.len() {
                if b[i] == b'%' {
                    let h = s.get(i + 1..i + 3)?;
                    out.push(u8::from_str_radix(h, 16).ok()?);
                    ch = true;
                    i += 3;
                } else {
                    out.push(b[i]);
                    i += 1;
                }
            }
            Some((String::from_utf8(out).ok()?, ch))
        }
        assert_eq!(safe_relative_redirect("/dashboard", dec_layer), Some("/dashboard"));
        assert_eq!(safe_relative_redirect("/%5cevil.com", dec_layer), None);
        assert_eq!(safe_relative_redirect("/%255cevil.com", dec_layer), None);
        assert_eq!(safe_relative_redirect("/%25%25%255cevil.com", dec_layer), None);
        assert_eq!(safe_relative_redirect("/%25%25%25%255cevil.com", dec_layer), None);
        "#,
    );
}

#[test]
fn level_06_audit_all_seven_rust_lib_blocks_externally_constructable() {
    use std::path::Path;
    let level_dir =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../level-06-web-and-application-security");

    // 1 & 2) Lesson 6.1b: both CounterGuard rust,lib blocks
    let l01b =
        std::fs::read_to_string(level_dir.join("01b-passkeys-argon2id-and-mfa-hardening.md"))
            .unwrap();
    let b_cg_state = extract_l06_rust_block(&l01b, "pub fn state(&self)");
    compile_and_run_l06_lib_consumer(
        "l01b_counter_guard_state",
        &b_cg_state,
        r#"
        use l06_snippet::{CounterGuard, PasskeyStatus, SyncState};
        assert!(CounterGuard::try_new(5, SyncState::Synced).is_err());
        let g = CounterGuard::try_new(0, SyncState::Synced).unwrap();
        let (cnt, sync, st) = g.state();
        assert_eq!(cnt, 0);
        assert!(matches!(sync, SyncState::Synced));
        assert!(matches!(st, PasskeyStatus::Active));
        let d = CounterGuard::try_new(2, SyncState::DeviceBound).unwrap();
        assert_eq!(d.state().0, 2);
        "#,
    );
    let b_cg_check = extract_l06_rust_block(&l01b, "pub fn check_counter(g: &mut CounterGuard");
    compile_and_run_l06_lib_consumer(
        "l01b_counter_guard_check",
        &b_cg_check,
        r#"
        use l06_snippet::counter_guard::{SyncState, check_counter, try_new};
        let mut s = try_new(0, SyncState::Synced).unwrap();
        assert_eq!(check_counter(&mut s, 0), Ok(()));
        let mut d = try_new(1, SyncState::DeviceBound).unwrap();
        assert_eq!(check_counter(&mut d, 2), Ok(()));
        assert_eq!(check_counter(&mut d, 2), Err("cloned"));
        assert_eq!(check_counter(&mut d, 3), Err("frozen"));
        "#,
    );

    // 3 & 4) Lesson 6.2: vault::StaticIssuer (SessionVerifier) and fetch_invoice
    let l02 = std::fs::read_to_string(level_dir.join("02-authorization-idor-and-data-exposure.md"))
        .unwrap();
    let b_static = extract_l06_rust_block(&l02, "pub struct StaticIssuer(");
    compile_and_run_l06_lib_consumer(
        "l02_static_issuer_session_verifier",
        &b_static,
        r#"
        use l06_snippet::vault::{ISSUER, SessionVerifier};
        assert!(ISSUER.verify("adm").is_some());
        assert!(ISSUER.verify("mem").is_some());
        assert!(ISSUER.verify("forged").is_none());
        "#,
    );
    let b_fetch = extract_l06_rust_block(&l02, "pub fn fetch_invoice");
    compile_and_run_l06_lib_consumer(
        "l02_fetch_invoice_constructable",
        &b_fetch,
        r#"
        use l06_snippet::{fetch_invoice, scoped_invoice, verify_actor};
        let adm = verify_actor("adm").unwrap();
        let mem = verify_actor("mem").unwrap();
        assert!(verify_actor("forged").is_none());
        let data = [scoped_invoice(1, 50, 10), scoped_invoice(2, 50, 10)];
        assert!(fetch_invoice(&data, &mem, 50).is_some());
        assert!(fetch_invoice(&data, &adm, 50).is_some());
        let other = [scoped_invoice(2, 50, 10)];
        assert!(fetch_invoice(&other, &adm, 50).is_none());
        "#,
    );

    // 5 & 6) Lesson 6.5c: Issuer (SessionVerifier) and Issuer::from_store
    let l05c =
        std::fs::read_to_string(level_dir.join("05c-routing-webhooks-and-graphql-security.md"))
            .unwrap();
    let b_sv = extract_l06_rust_block(&l05c, "pub trait SessionVerifier");
    compile_and_run_l06_lib_consumer(
        "l05c_issuer_session_verifier",
        &b_sv,
        r#"
        use l06_snippet::{ISSUER, SessionVerifier};
        assert!(ISSUER.verify("adm").is_some());
        assert!(ISSUER.verify("mem").is_some());
        assert!(ISSUER.verify("forged").is_none());
        "#,
    );
    let b_issuer = extract_l06_rust_block(&l05c, "pub fn from_store()");
    compile_and_run_l06_lib_consumer(
        "l05c_issuer_from_store",
        &b_issuer,
        r#"
        use l06_snippet::Issuer;
        let issuer = Issuer::from_store();
        assert!(issuer.verify("adm").is_some());
        assert!(issuer.verify("mem").is_some());
        assert!(issuer.verify("forged").is_none());
        "#,
    );

    // 7) Lesson 6.7: container_proof::HardenedRelease with verify_proofs
    let l07 =
        std::fs::read_to_string(level_dir.join("07-owasp-2020-2026-matrix-and-rust-defenses.md"))
            .unwrap();
    let b_rel = extract_l06_rust_block(&l07, "pub struct HardenedRelease");
    compile_and_run_l06_lib_consumer(
        "l07_hardened_release_approve",
        &b_rel,
        r#"
        use l06_snippet::container_proof::{HardenedRelease, verify_proofs};
        let hex64 = "a".repeat(64);
        assert!(verify_proofs(0, &hex64, 1000).is_none());
        assert!(verify_proofs(7, &hex64, 0).is_none());
        let (t, s, c) = verify_proofs(7, &hex64, 1000).unwrap();
        let _release = HardenedRelease::approve(t, s, c);
        "#,
    );
}

#[test]
fn level_06_audit_challenges_and_walkthrough_parity() {
    use std::path::Path;
    let level_dir =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../level-06-web-and-application-security");

    // 1) Lesson 6.1: OtpGuard asserts both replay lockout and 3-failure permanent lockout
    let l01 =
        std::fs::read_to_string(level_dir.join("01-authentication-identity-and-ato.md")).unwrap();
    let b_otp = extract_l06_rust_block(&l01, "pub struct OtpGuard");
    compile_and_run_l06_std_snippet(
        "audit_l01_otp_guard",
        &b_otp,
        r#"
        let mut lock = OtpGuard::new(*b"123456");
        for _ in 0..3 {
            assert_eq!(lock.verify(b"999999"), Ok(false));
        }
        assert_eq!(lock.verify(b"123456"), Err("locked"));
        "#,
    );

    // 2) Lesson 6.1c: DeviceTokenVault::rotate_or_revoke rotation, reuse, theft revocation
    let l01c =
        std::fs::read_to_string(level_dir.join("01c-account-recovery-and-enterprise-identity.md"))
            .unwrap();
    let b_vault = extract_l06_rust_block(&l01c, "fn rotate_or_revoke(");
    compile_and_run_l06_std_snippet(
        "audit_l01c_device_token_vault",
        &b_vault,
        r#"
        let fnv = |s: &str| s.bytes().fold(0x811c9dc5usize, |a, b| (a ^ b as usize).wrapping_mul(0x01000193));
        let mut vault = DeviceTokenVault([("sel1", (7, fnv("v1"))), ("sel2", (7, fnv("other")))].into());
        assert_eq!(vault.rotate_or_revoke(["sel1", "v1", ""], fnv), Err(E::Bad));
        assert_eq!(vault.rotate_or_revoke(["sel1", "v1", "a;b"], fnv), Err(E::Bad));
        assert_eq!(vault.rotate_or_revoke(["sel1", "v1", "v2"], fnv), Ok(7));
        assert_eq!(vault.rotate_or_revoke(["sel1", "v2", "v2"], fnv), Err(E::ValidatorReused));
        assert_eq!(vault.rotate_or_revoke(["sel1", "v1", "v3"], fnv), Err(E::TheftDetected(7)));
        assert!(vault.0.is_empty());
        "#,
    );

    // 3) Walkthrough and appendix symbol parity across 02, 05, 05b, 05c
    let l02 = std::fs::read_to_string(level_dir.join("02-authorization-idor-and-data-exposure.md"))
        .unwrap();
    assert!(
        l02.contains("parts.headers.get(header::AUTHORIZATION)")
            && l02.contains("let now_unix = SystemTime::now()")
            && l02.contains("Actor::authenticate_at(token, state.as_ref(), now_unix)"),
        "Lesson 6.2 Axum FromRequestParts code must match its Arabic walkthrough identifiers"
    );

    let l05 = std::fs::read_to_string(level_dir.join("05-protocol-ssrf-and-request-smuggling.md"))
        .unwrap();
    assert!(
        !l05.contains("validate_h2_final") && l05.contains("validate_h2_downgrade_headers"),
        "Lesson 6.5 must reference validate_h2_downgrade_headers instead of validate_h2_final"
    );

    let l05b =
        std::fs::read_to_string(level_dir.join("05b-cache-poisoning-and-race-conditions.md"))
            .unwrap();
    assert!(
        !l05b.contains("حارس مسار التخزين المؤقت الكامل (`check_cache_deception`)")
            && l05b.contains("canonicalize_cache_key"),
        "Lesson 6.5b Appendix 1 heading must match canonicalize_cache_key"
    );

    let l05c =
        std::fs::read_to_string(level_dir.join("05c-routing-webhooks-and-graphql-security.md"))
            .unwrap();
    assert!(
        !l05c.contains("WebhookGuard")
            && l05c.contains("WebhookVerifier")
            && l05c.contains("fn safe_relative_redirect("),
        "Lesson 6.5c must reference WebhookVerifier and implement safe_relative_redirect"
    );
}
