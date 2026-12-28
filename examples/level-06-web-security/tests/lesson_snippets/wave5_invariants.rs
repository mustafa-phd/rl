use super::{
    compile_and_run_l06_lib_consumer, compile_and_run_l06_std_snippet, extract_l06_rust_block,
    read_l06_lesson,
};

#[test]
fn level_06_rebuilt_l65_to_l67_bypass_regressions() {
    // 1) Lesson 6.5: SSRF + chunked EOF + HTTP/1.1 & HTTP/2 guards
    let l65 = read_l06_lesson("05-protocol-ssrf-and-request-smuggling.md");
    assert!(!l65.contains("rust,ignore"));
    assert!(
        l65.contains("100.64.0.1")
            && l65.contains("0x7f000001")
            && l65.contains("2606:4700:4700::1111"),
        "Lesson 6.5 must cover CGNAT, 0x7f000001 rejection, and public IPv6 allowance"
    );
    assert!(
        l65.contains("validate_pinned_webhook_target") && l65.contains("PinnedPublicEndpoint"),
        "Lesson 6.5 must delegate pinned webhook validation and enforce PinnedPublicEndpoint"
    );
    assert!(
        l65.contains("ChunkParseError::TruncatedSize")
            && l65.contains("ChunkParseError::TruncatedPayload")
            && l65.contains("\"+5\""),
        "Lesson 6.5 must reject truncated chunked EOF and +5 Content-Length"
    );
    let b_chunked = extract_l06_rust_block(&l65, "struct ChunkedBodyIter");
    compile_and_run_l06_std_snippet(
        "wave5_l65_chunked_eof",
        &b_chunked,
        r#"
        assert_eq!(ChunkedBodyIter::new(b"", 1024).next_chunk(), Err(ChunkParseError::TruncatedSize));
        assert_eq!(
            ChunkedBodyIter::new(b"4\r\nRu", 1024).next_chunk(),
            Err(ChunkParseError::TruncatedPayload)
        );
        let mut eof_after_chunk = ChunkedBodyIter::new(b"4\r\nRust\r\n", 1024);
        assert_eq!(eof_after_chunk.next_chunk(), Ok(Some(b"Rust".as_slice())));
        assert_eq!(eof_after_chunk.next_chunk(), Err(ChunkParseError::TruncatedSize));
        "#,
    );

    // 2) Lesson 6.5b: UTF-8 query preservation & CouponLedger empty key rejection
    let l65b = read_l06_lesson("05b-cache-poisoning-and-race-conditions.md");
    assert!(!l65b.contains("rust,ignore"));
    let b_coupon = extract_l06_rust_block(&l65b, "struct CouponLedger");
    compile_and_run_l06_std_snippet(
        "wave5_l65b_coupon_ledger",
        &b_coupon,
        r#"
        let mut l = CouponLedger::new(1);
        assert!(l.redeem("").is_err());
        assert!(l.redeem("   ").is_err());
        assert_eq!(l.redeem("k1"), Ok(0));
        assert!(l.redeem("k1").is_err());
        "#,
    );

    // 3) Lesson 6.5c: GraphQL scanner + safe_relative_redirect + ActorContext/FieldAuthzPolicy
    let l65c = read_l06_lesson("05c-routing-webhooks-and-graphql-security.md");
    assert!(!l65c.contains("rust,ignore"));
    assert!(
        l65c.contains("GraphqlScanError::UnterminatedString")
            && l65c.contains("GraphqlScanError::UnterminatedBlockString")
            && l65c.contains("IntrospectionPolicy")
            && l65c.contains("FieldAuthzPolicy")
            && l65c.contains("ActorContext"),
        "Lesson 6.5c must include token-aware GraphQL scanner and ActorContext/FieldAuthzPolicy"
    );

    // 4) Lesson 6.6: classify_route rejects /%6detrics & fullwidth /ｍｅｔｒｉｃｓ; cites CVE-2024-28182/RUSTSEC-2024-0332
    let l66 = read_l06_lesson("06-infrastructure-dos-and-patch-bypass.md");
    assert!(!l66.contains("rust,ignore"));
    assert!(
        l66.contains("/%6detrics") && l66.contains("ｍｅｔｒｉｃｓ"),
        "Lesson 6.6 must test percent-encoded and fullwidth route bypasses"
    );
    assert!(
        l66.contains("CVE-2024-28182")
            && l66.contains("RUSTSEC-2024-0332")
            && !l66.contains("CVE-2024-27316"),
        "Lesson 6.6 must cite CVE-2024-28182 / RUSTSEC-2024-0332 instead of CVE-2024-27316"
    );
}

#[test]
fn level_06_wave5_l61_to_l67_anti_regression_invariants() {
    // 1) Lesson 6.1: extracted auth_flow + OtpGuard
    let l61 = read_l06_lesson("01-authentication-identity-and-ato.md");
    assert!(
        !l61.contains("pub fn rotate<") && !l61.contains("pub fn token(&self)"),
        "Lesson 6.1 must keep session rotation internal and avoid exposing raw token(&self)"
    );
    let b_otp = extract_l06_rust_block(&l61, "pub struct OtpGuard");
    compile_and_run_l06_std_snippet(
        "wave5_l61_otp_guard",
        &b_otp,
        r#"
        let mut g = OtpGuard::new(*b"482910");
        for _ in 0..3 {
            assert_eq!(g.verify(b"000000"), Ok(false));
        }
        assert_eq!(g.verify(b"482910"), Err(OtpGuardError::LockedOrConsumed));
        "#,
    );

    // 2) Lesson 6.1c: extracted DeviceTokenVault
    let l61c = read_l06_lesson("01c-account-recovery-and-enterprise-identity.md");
    let b_vault = extract_l06_rust_block(&l61c, "struct DeviceTokenVault");
    compile_and_run_l06_std_snippet(
        "wave5_l61c_device_token_vault",
        &b_vault,
        r#"
        let mut dv = DeviceTokenVault::new();
        assert!(dv.register_device(1, "", "v1").is_err());
        assert!(dv.register_device(1, "s1", "v1").is_ok());
        assert!(dv.register_device(1, "s1", "v2").is_err());
        assert!(dv.register_device(1, "s2", "v2").is_ok());
        assert!(dv.rotate_or_revoke("s1", "v1", "").is_err());
        assert_eq!(dv.rotate_or_revoke("s1", "wrong", "v3"), Err(VaultError::TheftDetected(1)));
        "#,
    );

    // 3) Lesson 6.2 & 6.3: TenantScoped + CsrfGuard
    let l62 = read_l06_lesson("02-authorization-idor-and-data-exposure.md");
    assert!(l62.contains("pub enum Role") && l62.contains("TenantScoped"));
    let l63 = read_l06_lesson("03-csrf-clickjacking-cors-and-cswsh.md");
    assert!(l63.contains("frame_csrf_payload") && l63.contains("CsrfGuard"));

    // 4) Lesson 6.4: extracted jpeg_sof_dims handles preceding APP0 (0xE0)
    let l64 = read_l06_lesson("04-injection-xss-file-upload-and-parsing.md");
    let b_jpeg = extract_l06_rust_block(&l64, "pub fn jpeg_sof_dims(");
    compile_and_run_l06_lib_consumer(
        "wave5_l64_jpeg_app0_then_sof",
        &b_jpeg,
        r#"
        use l06_snippet::{JpegSofError, jpeg_sof_dims};
        let jpeg_with_app0 = [
            0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x02, 0xFF, 0xC0, 0x00, 0x08, 0x08, 0x00, 0x04, 0x00, 0x06, 0x01,
        ];
        assert_eq!(jpeg_sof_dims(&jpeg_with_app0), Ok((6, 4)));
        let truncated_sof = [
            0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x02, 0xFF, 0xC0, 0x00, 0x07, 0x08, 0x00, 0x04, 0x00, 0x06,
        ];
        assert_eq!(jpeg_sof_dims(&truncated_sof), Err(JpegSofError::TruncatedSof));
        "#,
    );

    // 5) Lesson 6.5: multicast SSRF + H2 CRLF
    let l65 = read_l06_lesson("05-protocol-ssrf-and-request-smuggling.md");
    assert!(l65.contains("is_multicast()") && l65.contains("is_safe_h2_pair"));

    // 6) Lesson 6.6: IIS Tilde (~1 / 8.3)
    let l66 = read_l06_lesson("06-infrastructure-dos-and-patch-bypass.md");
    assert!(l66.contains("IIS Tilde") && l66.contains("~1") && l66.contains("8.3"));

    // 7) Lesson 6.7: extracted release_proofs::NonRootContainer with typed RootFsPolicy
    let l67 = read_l06_lesson("07-owasp-2020-2026-matrix-and-rust-defenses.md");
    assert!(!l67.contains("fn verify(uid: u32, ro_fs: bool)"));
    let b_rel = extract_l06_rust_block(&l67, "mod release_proofs");
    compile_and_run_l06_std_snippet(
        "wave5_l67_non_root_container",
        &b_rel,
        r#"
        assert!(NonRootContainer::verify(0, RootFsPolicy::ReadOnly).is_err());
        assert!(NonRootContainer::verify(1000, RootFsPolicy::Writable).is_err());
        assert_eq!(NonRootContainer::verify(1000, RootFsPolicy::ReadOnly).unwrap().uid(), 1000);
        "#,
    );
}
