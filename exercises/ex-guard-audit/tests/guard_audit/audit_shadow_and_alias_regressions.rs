//! اختبارات انحدار الموجة 6A لمدقّق `ex-guard-audit`:
//! - توحيد `ct_and_headers` على `walk_reachable_block` (رفض فروع ميتة / ما بعد return / إغلاقات غير مستدعاة)
//! - ترقية `audit_app_state_and_order_by` بـ `walk_expanded_items` وحلّ `use`/`type` aliases
//! - استبدال كاشف `.fill(0)` في `audit_stack_buf_zeroize` بمحرّك التلويث غير المتطاير.

use ex_guard_audit::{
    ParsedSource, audit_app_state_and_order_by, audit_constant_time_helpers,
    audit_from_request_parts_raw_headers, audit_stack_buf_zeroize,
};

pub fn run() {
    test_ct_helpers_reject_dead_branches();
    test_from_request_parts_rejects_dead_auth_calls();
    test_app_state_resolves_use_and_type_aliases_and_macros();
    test_stack_buf_zeroize_taint_engine();
}

fn test_ct_helpers_reject_dead_branches() {
    for (label, src) in [
        (
            "post-return black_box",
            r#"
            fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let mut diff = 0u8;
                for (x, y) in a.iter().zip(b) { diff |= x ^ y; }
                return diff == 0;
                let _ = std::hint::black_box(diff);
            }
            "#,
        ),
        (
            "false && black_box short-circuit",
            r#"
            fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let mut diff = 0u8;
                for (x, y) in a.iter().zip(b) { diff |= x ^ y; }
                let _ = false && { let _ = std::hint::black_box(diff); true };
                diff == 0
            }
            "#,
        ),
        (
            "uninvoked closure black_box",
            r#"
            fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let mut diff = 0u8;
                for (x, y) in a.iter().zip(b) { diff |= x ^ y; }
                let _ = || std::hint::black_box(diff);
                diff == 0
            }
            "#,
        ),
    ] {
        let parsed = ParsedSource::parse(src).unwrap();
        let findings = audit_constant_time_helpers(&ex_guard_audit::AuditContext::new(&parsed));
        assert!(
            findings.iter().any(|f| f.kind == "ct_eq_unhardened"),
            "ct_and_headers must reject dead-path bypass ({label}): {findings:?}"
        );
    }

    let valid_ct = r#"
        fn ct_eq(a: &[u8], b: &[u8]) -> bool {
            let mut diff = 0u8;
            for (x, y) in a.iter().zip(b) { diff |= x ^ y; }
            std::hint::black_box(diff) == 0
        }
    "#;
    let parsed = ParsedSource::parse(valid_ct).unwrap();
    assert!(audit_constant_time_helpers(&ex_guard_audit::AuditContext::new(&parsed)).is_empty());

    // Harness-false test functions (`fn test_*` without `#[test]`) must not be misclassified as
    // production constant-time helpers, while real non-test `*_ct_eq*` helpers still fail closed.
    let harness_test_src = r#"
        fn test_unified_shadowed_ct_eq_and_accumulator_loops() {
            let _ = 1u8 ^ 2u8;
        }
        fn helper_test_ct_eq(a: &[u8], b: &[u8]) -> bool {
            a == b
        }
    "#;
    let parsed_harness = ParsedSource::parse(harness_test_src).unwrap();
    let harness_findings =
        audit_constant_time_helpers(&ex_guard_audit::AuditContext::new(&parsed_harness));
    assert_eq!(harness_findings.len(), 1, "{harness_findings:?}");
    assert_eq!(harness_findings[0].item_name, "helper_test_ct_eq");
}

fn test_from_request_parts_rejects_dead_auth_calls() {
    for (label, src) in [
        (
            "if false Actor::authenticate",
            r#"
            impl FromRequestParts<AppState> for CurrentActor {
                async fn from_request_parts(parts: &mut Parts, _s: &AppState) -> Result<Self, ()> {
                    if false { let _ = Actor::authenticate("tok"); }
                    let _ = parts.headers.get("x-user-id");
                    Ok(Self)
                }
            }
            "#,
        ),
        (
            "post-return Actor::authenticate",
            r#"
            impl FromRequestParts<AppState> for CurrentActor {
                async fn from_request_parts(parts: &mut Parts, _s: &AppState) -> Result<Self, ()> {
                    let _ = parts.headers.get("x-tenant-id");
                    return Ok(Self);
                    let _ = Actor::authenticate("tok");
                }
            }
            "#,
        ),
        (
            "uninvoked closure AuthIssuer",
            r#"
            impl FromRequestParts<AppState> for CurrentActor {
                async fn from_request_parts(parts: &mut Parts, _s: &AppState) -> Result<Self, ()> {
                    let _ = || AuthIssuer::verify("tok");
                    let _ = parts.headers.get("x-role");
                    Ok(Self)
                }
            }
            "#,
        ),
    ] {
        let parsed = ParsedSource::parse(src).unwrap();
        let findings =
            audit_from_request_parts_raw_headers(&ex_guard_audit::AuditContext::new(&parsed));
        assert!(
            findings
                .iter()
                .any(|f| f.kind == "from_request_parts_raw_header"),
            "FromRequestParts must reject dead auth call bypass ({label}): {findings:?}"
        );
    }

    let valid_auth = r#"
        impl FromRequestParts<AppState> for CurrentActor {
            async fn from_request_parts(parts: &mut Parts, _s: &AppState) -> Result<Self, ()> {
                let tok = parts.headers.get("x-user-id").unwrap();
                let _ = Actor::authenticate(tok);
                Ok(Self)
            }
        }
    "#;
    let parsed = ParsedSource::parse(valid_auth).unwrap();
    assert!(
        audit_from_request_parts_raw_headers(&ex_guard_audit::AuditContext::new(&parsed))
            .is_empty()
    );
}

fn test_app_state_resolves_use_and_type_aliases_and_macros() {
    for (label, src) in [
        (
            "local type alias to String",
            "type RawSecret = String;\nstruct AppState { api_key: RawSecret }",
        ),
        (
            "use alias to String",
            "use std::string::String as S;\nstruct AppState { hmac_secret: S }",
        ),
        (
            "nested type alias to Vec<u8>",
            "type Byte = u8;\ntype KeyBuf = Vec<Byte>;\nstruct AppState { signing_key: KeyBuf }",
        ),
        (
            "macro-generated AppState",
            r#"
            macro_rules! mk_state {
                () => { struct AppState { password_hash: String } };
            }
            mk_state!();
            "#,
        ),
    ] {
        let parsed = ParsedSource::parse(src).unwrap();
        let findings = audit_app_state_and_order_by(
            &ex_guard_audit::AuditContext::new(&parsed).with_skip_cfg_test(true),
        );
        assert!(
            findings
                .iter()
                .any(|f| f.kind == "app_state_raw_secret_field"),
            "audit_app_state_and_order_by must catch ({label}): {findings:?}"
        );
    }

    let clean_state = "struct AppState { hmac_key: Zeroizing<Vec<u8>> }";
    let parsed = ParsedSource::parse(clean_state).unwrap();
    assert!(
        audit_app_state_and_order_by(
            &ex_guard_audit::AuditContext::new(&parsed).with_skip_cfg_test(true)
        )
        .is_empty()
    );
}

fn test_stack_buf_zeroize_taint_engine() {
    for (label, src) in [
        (
            "renamed stack array .fill(0)",
            "fn process() { let mut x = [0u8; 32]; x.fill(0); }",
        ),
        (
            "ptr::write_bytes zeroing",
            "fn process() { let mut x = [0u8; 32]; unsafe { core::ptr::write_bytes(x.as_mut_ptr(), 0, x.len()); } }",
        ),
        (
            "mut-ref loop zeroing",
            "fn process() { let mut x = [0u8; 32]; for b in &mut x { *b = 0; } }",
        ),
        (
            "chained iterator map().count() zeroing",
            "fn process() { let mut x = [0u8; 32]; let _ = x.iter_mut().map(|b| *b = 0).count(); }",
        ),
        (
            "Drop impl non-volatile overwrite",
            "struct Sec([u8; 32]); impl Drop for Sec { fn drop(&mut self) { self.0.fill(0); } }",
        ),
    ] {
        let parsed = ParsedSource::parse(src).unwrap();
        let findings = audit_stack_buf_zeroize(&ex_guard_audit::AuditContext::new(&parsed));
        assert!(
            !findings.is_empty(),
            "audit_stack_buf_zeroize must flag ({label})"
        );
    }

    // Valid patterns must produce zero findings
    for (label, src) in [
        (
            "normal non-zero write to stack buffer",
            "fn encode() -> [u8; 4] { let mut buf = [0u8; 4]; buf[0] = 0x42; buf }",
        ),
        (
            "volatile zeroize",
            "fn zeroize_buf(buf: &mut [u8]) { for b in buf.iter_mut() { unsafe { core::ptr::write_volatile(b, 0); } } }",
        ),
    ] {
        let parsed = ParsedSource::parse(src).unwrap();
        let findings = audit_stack_buf_zeroize(&ex_guard_audit::AuditContext::new(&parsed));
        assert!(
            findings.is_empty(),
            "audit_stack_buf_zeroize must NOT flag valid code ({label}): {findings:?}"
        );
    }
}
