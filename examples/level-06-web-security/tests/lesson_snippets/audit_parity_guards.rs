use super::*;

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

    // 1 & 2) Lesson 6.1b: CounterGuard try_new, state, and check_counter rust,lib blocks
    let l01b =
        std::fs::read_to_string(level_dir.join("01b-passkeys-argon2id-and-mfa-hardening.md"))
            .unwrap();
    let b_cg_mod = extract_l06_rust_block(&l01b, "pub mod counter_guard");
    compile_and_run_l06_lib_consumer(
        "l01b_counter_guard_mod",
        &b_cg_mod,
        r#"
        use l06_snippet::counter_guard::{SyncState, try_new};
        assert!(try_new(5, SyncState::Synced).is_err());
        assert!(try_new(0, SyncState::Synced).is_ok());
        assert!(try_new(2, SyncState::DeviceBound).is_ok());
        "#,
    );
    let b_cg_state = extract_l06_rust_block(&l01b, "pub fn state(&self)");
    compile_and_run_l06_lib_consumer(
        "l01b_counter_guard_state",
        &b_cg_state,
        r#"
        use l06_snippet::{CounterGuard, PasskeyStatus};
        assert!(CounterGuard::try_new(5, true).is_err());
        let g = CounterGuard::try_new(0, true).unwrap();
        let (sync, st) = g.state();
        assert!(sync);
        assert!(matches!(st, PasskeyStatus::Active(0)));
        let d = CounterGuard::try_new(2, false).unwrap();
        assert!(matches!(d.state(), (false, PasskeyStatus::Active(2))));
        "#,
    );
    let b_cg_check = extract_l06_rust_block(&l01b, "pub fn check_counter(st: &mut PasskeyStatus");
    compile_and_run_l06_lib_consumer(
        "l01b_counter_guard_check",
        &b_cg_check,
        r#"
        use l06_snippet::{PasskeyStatus, check_counter};
        let mut s = PasskeyStatus::Active(0);
        assert_eq!(check_counter(&mut s, true, 0), Ok(()));
        let mut d = PasskeyStatus::Active(1);
        assert_eq!(check_counter(&mut d, false, 2), Ok(()));
        assert_eq!(check_counter(&mut d, false, 2), Err("cloned"));
        assert_eq!(check_counter(&mut d, false, 3), Err("frozen"));
        "#,
    );

    // 3 & 4) Lesson 6.2: StaticIssuer (SessionVerifier) and fetch_invoice
    let l02 = std::fs::read_to_string(level_dir.join("02-authorization-idor-and-data-exposure.md"))
        .unwrap();
    let b_static = extract_l06_rust_block(&l02, "pub struct StaticIssuer(");
    compile_and_run_l06_lib_consumer(
        "l02_static_issuer_session_verifier",
        &b_static,
        r#"
        use l06_snippet::{ISSUER, SessionVerifier};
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
        use l06_snippet::{fetch_invoice, verify_actor};
        let adm = verify_actor("adm").unwrap();
        let mem = verify_actor("mem").unwrap();
        assert!(verify_actor("forged").is_none());
        let data = [(1, 50, 10), (2, 50, 10)];
        assert_eq!(fetch_invoice(&data, &mem, 50), Some((1, 50, 10)));
        assert_eq!(fetch_invoice(&data, &adm, 50), Some((1, 50, 10)));
        let other = [(2, 50, 10)];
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

    // 7) Lesson 6.7: container_proof::HardenedRelease paired with verify_proofs
    let l07 =
        std::fs::read_to_string(level_dir.join("07-owasp-2020-2026-matrix-and-rust-defenses.md"))
            .unwrap();
    let b_vp = extract_l06_rust_block(&l07, "pub fn verify_proofs");
    let b_rel = extract_l06_rust_block(&l07, "pub struct HardenedRelease");
    let rel_items = b_rel
        .lines()
        .filter(|l| {
            !l.trim().starts_with("pub mod container_proof")
                && !l.trim().starts_with("pub struct TenantId")
                && !l.trim().starts_with("pub struct Sha256Digest")
                && !l.trim().starts_with("pub struct NonRootContainer")
        })
        .collect::<Vec<_>>()
        .join("\n");
    let combined_rel = format!("{}\n{}", b_vp.trim_end().trim_end_matches('}'), rel_items);
    compile_and_run_l06_lib_consumer(
        "l07_hardened_release_approve",
        &combined_rel,
        r#"
        use l06_snippet::container_proof::{HardenedRelease, RootFsPolicy, verify_proofs};
        let hex64 = "a".repeat(64);
        assert!(verify_proofs(0, &hex64, 1000, RootFsPolicy::ReadOnly).is_none());
        assert!(verify_proofs(7, &hex64, 0, RootFsPolicy::ReadOnly).is_none());
        assert!(verify_proofs(7, &hex64, 1000, RootFsPolicy::Writable).is_none());
        let (t, s, c) = verify_proofs(7, &hex64, 1000, RootFsPolicy::ReadOnly).unwrap();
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

    // 2) Lesson 6.1c: rotate_or_revoke rotation, reuse, theft revocation
    let l01c =
        std::fs::read_to_string(level_dir.join("01c-account-recovery-and-enterprise-identity.md"))
            .unwrap();
    let b_vault = extract_l06_rust_block(&l01c, "fn rotate_or_revoke(");
    compile_and_run_l06_std_snippet(
        "audit_l01c_device_token_vault",
        &b_vault,
        r#"
        let fnv = |s: &str| s.bytes().fold(0x811c9dc5usize, |a, b| (a ^ b as usize).wrapping_mul(0x01000193));
        let mut db = std::collections::HashMap::from([("sel1", (7, fnv("v1"))), ("sel2", (7, fnv("other")))]);
        assert_eq!(rotate_or_revoke(&mut db, ["sel1", "v1", ""], fnv), Err("bad"));
        assert_eq!(rotate_or_revoke(&mut db, ["sel1", "v1", "a;b"], fnv), Err("bad"));
        assert_eq!(rotate_or_revoke(&mut db, ["sel1", "v1", "v2"], fnv), Ok(7));
        assert_eq!(rotate_or_revoke(&mut db, ["sel1", "v2", "v2"], fnv), Err("reused"));
        assert_eq!(rotate_or_revoke(&mut db, ["sel1", "v1", "v3"], fnv), Err("theft"));
        assert!(db.is_empty());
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
