//! اختبارات انحدار Wave 29A في `ex-guard-audit`:
//! - سمات FFI المتعددة: `#[unsafe(link_section = ".text", no_mangle)]` و`#[repr(align(16), C)]`
//! - الأسماء المستعارة العامة في `level11_slsa_gate` (`Flag<bool>`)
//! - المعاملات الافتراضية المتسلسلة في `token_issuer_secret` (`Bad<T = String, U = T>`)
//! - التداخل الذاتي للأسماء المستعارة في `ffi_audit` (`Arr<Arr<u32>>`)
//! - عزل النطاقات المعجمية في `ffi_audit` (`mod decoy { type MyStr = u32; }` لا يخفي `type MyStr = String;`)
//! - تطبيع المسافات والأسطر المتعددة قبل مطابقة `ORDER BY` في `format!`

use ex_guard_audit::{
    ParsedSource, audit_app_state_and_order_by, audit_foreign_mod_ffi,
    audit_from_request_parts_raw_headers, audit_level11_slsa_gate, audit_session_auth_drift,
    audit_token_issuer_secret,
};

#[test]
fn ffi_nested_meta_catches_unsafe_link_section_no_mangle_and_accepts_repr_align_c() {
    let bypass_src = r#"
        #[unsafe(link_section = ".text", no_mangle)]
        pub extern "C" fn exported_without_guard(x: u32) -> u32 {
            assert!(x > 0);
            x
        }
    "#;
    let parsed_bypass = ParsedSource::parse(bypass_src).expect("parse bypass");
    let findings = audit_foreign_mod_ffi(
        &ex_guard_audit::AuditContext::new(&parsed_bypass).with_skip_cfg_test(true),
    );
    assert!(
        findings
            .iter()
            .any(|f| f.kind == "ffi_missing_catch_unwind"),
        "expected ffi_missing_catch_unwind for #[unsafe(link_section = \".text\", no_mangle)], got: {findings:?}"
    );

    let safe_repr_src = r#"
        #[repr(align(16), C)]
        pub struct AlignedHeader {
            pub len: u32,
            pub flags: u32,
        }

        pub extern "C" fn inspect_hdr(hdr: AlignedHeader) -> u32 {
            std::panic::catch_unwind(|| hdr.len).unwrap_or(0)
        }
    "#;
    let parsed_safe = ParsedSource::parse(safe_repr_src).expect("parse safe repr");
    let safe_findings = audit_foreign_mod_ffi(
        &ex_guard_audit::AuditContext::new(&parsed_safe).with_skip_cfg_test(true),
    );
    assert!(
        !safe_findings
            .iter()
            .any(|f| f.kind == "ffi_non_repr_c_type"),
        "expected zero ffi_non_repr_c_type findings for #[repr(align(16), C)], got: {safe_findings:?}"
    );

    let non_c_align_src = r#"
        #[repr(align(16))]
        pub struct NotReprC {
            pub len: u32,
        }

        pub extern "C" fn bad_hdr(hdr: NotReprC) -> u32 {
            std::panic::catch_unwind(|| hdr.len).unwrap_or(0)
        }
    "#;
    let parsed_bad = ParsedSource::parse(non_c_align_src).expect("parse non-C align");
    let bad_findings = audit_foreign_mod_ffi(
        &ex_guard_audit::AuditContext::new(&parsed_bad).with_skip_cfg_test(true),
    );
    assert!(
        bad_findings.iter().any(|f| f.kind == "ffi_non_repr_c_type"),
        "expected ffi_non_repr_c_type for #[repr(align(16))] without C, got: {bad_findings:?}"
    );
}

#[test]
fn slsa_gate_catches_generic_bool_alias_flag_and_accepts_non_bool() {
    let bypass_src = r#"
        type Flag<T> = T;
        pub fn verify_slsa(sig_ok: Flag<bool>) -> bool {
            sig_ok
        }
    "#;
    let parsed_bypass = ParsedSource::parse(bypass_src).expect("parse slsa bypass");
    let findings = audit_level11_slsa_gate(
        &ex_guard_audit::AuditContext::new(&parsed_bypass).with_skip_cfg_test(true),
    );
    assert!(
        !findings.is_empty(),
        "expected level11_slsa_gate finding for Flag<bool>, got empty"
    );

    let safe_src = r#"
        type Flag<T> = T;
        pub fn verify_slsa_digest(sig_ok: Flag<u32>) -> bool {
            sig_ok == 0
        }
    "#;
    let parsed_safe = ParsedSource::parse(safe_src).expect("parse slsa safe");
    let safe_findings = audit_level11_slsa_gate(
        &ex_guard_audit::AuditContext::new(&parsed_safe).with_skip_cfg_test(true),
    );
    assert!(
        !safe_findings
            .iter()
            .any(|f| f.kind == "level11_slsa_bool_bypass"),
        "expected no bool bypass finding for Flag<u32>, got: {safe_findings:?}"
    );
}

#[test]
fn token_issuer_secret_catches_chained_default_type_params_and_accepts_secret_override() {
    let bypass_src = r#"
        type Bad<T = String, U = T> = U;
        pub fn issue_session_token() -> Bad {
            String::new()
        }
    "#;
    let parsed_bypass = ParsedSource::parse(bypass_src).expect("parse token bypass");
    let findings = audit_token_issuer_secret(
        &ex_guard_audit::AuditContext::new(&parsed_bypass).with_skip_cfg_test(true),
    );
    assert!(
        findings.iter().any(|f| f.kind == "token_issuer_secret"),
        "expected token_issuer_secret for chained default Bad<T = String, U = T>, got: {findings:?}"
    );

    let safe_src = r#"
        type Bad<T = String, U = T> = U;
        pub struct SecretString;
        pub fn issue_session_token() -> Bad<SecretString> {
            SecretString
        }
    "#;
    let parsed_safe = ParsedSource::parse(safe_src).expect("parse token safe");
    let safe_findings = audit_token_issuer_secret(
        &ex_guard_audit::AuditContext::new(&parsed_safe).with_skip_cfg_test(true),
    );
    assert!(
        safe_findings.is_empty(),
        "expected zero findings for Bad<SecretString>, got: {safe_findings:?}"
    );
}

#[test]
fn ffi_audit_accepts_self_nested_generic_array_alias_and_rejects_non_ffi_nested() {
    let safe_src = r#"
        type Arr<T> = [T; 2];
        #[repr(C)]
        pub struct Matrix { pub data: Arr<Arr<u32>> }
        pub extern "C" fn take_matrix(m: Matrix) -> u32 {
            std::panic::catch_unwind(|| m.data[0][0]).unwrap_or(0)
        }
    "#;
    let parsed_safe = ParsedSource::parse(safe_src).expect("parse safe nested alias");
    let safe_findings = audit_foreign_mod_ffi(
        &ex_guard_audit::AuditContext::new(&parsed_safe).with_skip_cfg_test(true),
    );
    assert!(
        safe_findings.is_empty(),
        "expected zero ffi_audit findings for Arr<Arr<u32>> in repr(C) struct, got: {safe_findings:?}"
    );

    let bad_src = r#"
        type Arr<T> = [T; 2];
        #[repr(C)]
        pub struct BadMatrix { pub data: Arr<Arr<String>> }
        pub extern "C" fn take_bad_matrix(m: BadMatrix) -> u32 {
            std::panic::catch_unwind(|| { let _ = m; 0 }).unwrap_or(0)
        }
    "#;
    let parsed_bad = ParsedSource::parse(bad_src).expect("parse bad nested alias");
    let bad_findings = audit_foreign_mod_ffi(
        &ex_guard_audit::AuditContext::new(&parsed_bad).with_skip_cfg_test(true),
    );
    assert!(
        bad_findings.iter().any(|f| f.kind == "ffi_non_repr_c_type"),
        "expected ffi_non_repr_c_type for Arr<Arr<String>>, got: {bad_findings:?}"
    );
}

#[test]
fn ffi_audit_respects_lexical_mod_scopes_for_type_aliases() {
    let src = r#"
        type MyStr = String;

        mod decoy {
            type MyStr = u32;

            pub extern "C" fn safe_in_decoy(x: MyStr) -> u32 {
                std::panic::catch_unwind(|| x).unwrap_or(0)
            }
        }

        pub extern "C" fn bad_at_root(x: MyStr) -> u32 {
            std::panic::catch_unwind(|| { let _ = x; 0 }).unwrap_or(0)
        }
    "#;
    let parsed = ParsedSource::parse(src).expect("parse scoped aliases");
    let findings =
        audit_foreign_mod_ffi(&ex_guard_audit::AuditContext::new(&parsed).with_skip_cfg_test(true));

    assert!(
        findings
            .iter()
            .any(|f| f.kind == "ffi_non_repr_c_type" && f.item_name == "bad_at_root"),
        "expected bad_at_root to resolve root MyStr = String and flag ffi_non_repr_c_type, got: {findings:?}"
    );
    assert!(
        !findings
            .iter()
            .any(|f| f.kind == "ffi_non_repr_c_type" && f.item_name == "safe_in_decoy"),
        "expected safe_in_decoy to resolve decoy::MyStr = u32 cleanly, got: {findings:?}"
    );
}

#[test]
fn order_by_guard_catches_multiline_and_multispace_sql_and_accepts_safe_queries() {
    let bypass_src = r#"
        pub fn q1(col: &str) -> String {
            format!("SELECT * FROM users ORDER\nBY {}", col)
        }
        pub fn q2(col: &str) -> String {
            format!("SELECT * FROM users ORDER  BY {}", col)
        }
        pub fn q3(col: &str) -> String {
            format!(
                "SELECT * FROM users ORDER
                 BY {}",
                col
            )
        }
        pub fn q4(col: &str) -> String {
            format!("SELECT * FROM users order\tby {}", col)
        }
    "#;
    let parsed_bypass = ParsedSource::parse(bypass_src).expect("parse order_by bypass");
    let findings = audit_app_state_and_order_by(
        &ex_guard_audit::AuditContext::new(&parsed_bypass).with_skip_cfg_test(true),
    );
    let count = findings
        .iter()
        .filter(|f| f.kind == "order_by_format_interpolation")
        .count();
    assert_eq!(
        count, 4,
        "expected 4 order_by_format_interpolation findings, got: {findings:?}"
    );

    let safe_src = r#"
        pub fn static_query() -> String {
            format!("SELECT * FROM users ORDER\nBY created_at")
        }
        pub fn non_order_by(val: &str) -> String {
            format!("SELECT * FROM users WHERE orderby = {}", val)
        }
    "#;
    let parsed_safe = ParsedSource::parse(safe_src).expect("parse order_by safe");
    let safe_findings = audit_app_state_and_order_by(
        &ex_guard_audit::AuditContext::new(&parsed_safe).with_skip_cfg_test(true),
    );
    assert!(
        safe_findings.is_empty(),
        "expected zero order_by findings for static/non-ORDER-BY queries, got: {safe_findings:?}"
    );
}

#[test]
fn l6_raw_headers_catches_local_const_and_bare_auth_path_and_accepts_safe_controls() {
    // Bypass 1: local const item hides raw identity header name inside FromRequestParts impl.
    let const_bypass = ParsedSource::parse(
        r#"
        struct CurrentUser;
        impl<S> FromRequestParts<S> for CurrentUser {
            async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, ()> {
                const HDR: &str = "x-user-id";
                let _ = parts.headers.get(HDR);
                Ok(CurrentUser)
            }
        }
        "#,
    )
    .expect("parse const bypass");
    let const_findings =
        audit_from_request_parts_raw_headers(&ex_guard_audit::AuditContext::new(&const_bypass));
    assert!(
        const_findings
            .iter()
            .any(|f| f.kind == "from_request_parts_raw_header"),
        "expected from_request_parts_raw_header for local const header, got: {const_findings:?}"
    );

    // Bypass 2: bare Expr::Path mentioning Actor::authenticate without invoking it.
    let path_bypass = ParsedSource::parse(
        r#"
        struct CurrentUser;
        impl<S> FromRequestParts<S> for CurrentUser {
            async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, ()> {
                let _ = Actor::authenticate;
                let _ = parts.headers.get("x-user-id");
                Ok(CurrentUser)
            }
        }
        "#,
    )
    .expect("parse bare path bypass");
    let path_findings =
        audit_from_request_parts_raw_headers(&ex_guard_audit::AuditContext::new(&path_bypass));
    assert!(
        path_findings
            .iter()
            .any(|f| f.kind == "from_request_parts_raw_header"),
        "expected from_request_parts_raw_header when auth helper is only referenced as Expr::Path, got: {path_findings:?}"
    );

    // Safe control: actual call to Actor::authenticate(parts) and unrelated local const.
    let safe_ctrl = ParsedSource::parse(
        r#"
        struct CurrentUser;
        impl<S> FromRequestParts<S> for CurrentUser {
            async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, ()> {
                const LABEL: &str = "content-type";
                let _ = LABEL;
                let _ = Actor::authenticate(parts);
                let _ = parts.headers.get("x-user-id");
                Ok(CurrentUser)
            }
        }
        "#,
    )
    .expect("parse safe header control");
    assert!(
        audit_from_request_parts_raw_headers(&ex_guard_audit::AuditContext::new(&safe_ctrl))
            .is_empty(),
        "expected zero findings when Actor::authenticate is actually called"
    );
}

#[test]
fn l6_session_auth_resolves_local_type_aliases_for_bool_refcell_and_scopes() {
    // Bypasses 3, 4, 5: local type aliases for bool, RefCell<Vec<String>>, and caller scopes.
    let bypass_src = r#"
        use std::cell::RefCell;
        type Flag = bool;
        type LogBuf = RefCell<Vec<String>>;
        type Scopes<'a> = &'a [&'a str];
        type ScopeVec = Vec<String>;

        pub struct AuthSession {
            audit: LogBuf,
        }
        pub fn promote_mfa(_s: &mut AuthSession, ok: Flag) {}
        pub fn check_access(caller_scopes: Scopes<'_>) -> bool { !caller_scopes.is_empty() }
        pub fn authorize_action(user_scopes: ScopeVec) -> bool { !user_scopes.is_empty() }
    "#;
    let parsed = ParsedSource::parse(bypass_src).expect("parse session alias bypass");
    let findings = audit_session_auth_drift(&ex_guard_audit::AuditContext::new(&parsed));
    assert!(
        findings
            .iter()
            .any(|f| f.kind == "auth_raw_bool_transition"),
        "expected auth_raw_bool_transition through type Flag = bool, got: {findings:?}"
    );
    assert!(
        findings
            .iter()
            .any(|f| f.kind == "session_refcell_audit_log"),
        "expected session_refcell_audit_log through type LogBuf, got: {findings:?}"
    );
    assert_eq!(
        findings
            .iter()
            .filter(|f| f.kind == "caller_scope_slice_param")
            .count(),
        2,
        "expected 2 caller_scope_slice_param findings through aliases, got: {findings:?}"
    );

    // Safe control: sealed capability types, no RefCell<Vec<String>>, no raw bool/scope slice.
    let safe_src = r#"
        type SessionId = u64;
        pub struct MfaProof;
        pub struct ActorContext;
        pub struct AuthSession {
            id: SessionId,
        }
        pub fn promote_mfa(_s: &mut AuthSession, _proof: MfaProof) {}
        pub fn check_access(_actor: &ActorContext) -> bool { true }
    "#;
    let safe_parsed = ParsedSource::parse(safe_src).expect("parse session safe control");
    let safe_findings = audit_session_auth_drift(&ex_guard_audit::AuditContext::new(&safe_parsed));
    assert!(
        safe_findings.is_empty(),
        "expected zero session_auth findings for safe control, got: {safe_findings:?}"
    );
}

#[test]
fn l6_order_by_catches_write_writeln_concat_and_sql_comments_and_accepts_safe_controls() {
    // Bypasses 6 & 7: write!/writeln!, concat!, and inline SQL comments (ORDER/*x*/BY, ORDER--c\nBY).
    let bypass_src = r#"
        use std::fmt::Write;
        pub fn b1(buf: &mut String, col: &str) {
            let _ = write!(buf, "SELECT * FROM items ORDER BY {}", col);
        }
        pub fn b2(buf: &mut String, col: &str) {
            let _ = writeln!(buf, "SELECT * FROM items ORDER BY {}", col);
        }
        pub fn b3(col: &str) -> String {
            format!(concat!("SELECT * FROM items ORDER ", "BY {}"), col)
        }
        pub fn b4(col: &str) -> String {
            format!("SELECT * FROM items ORDER/*x*/BY {}", col)
        }
        pub fn b5(buf: &mut String, col: &str) {
            let _ = write!(buf, concat!("SELECT * FROM items ORDER--c\n", "BY {}"), col);
        }
    "#;
    let parsed = ParsedSource::parse(bypass_src).expect("parse l6 order_by bypass");
    let findings = audit_app_state_and_order_by(
        &ex_guard_audit::AuditContext::new(&parsed).with_skip_cfg_test(true),
    );
    let count = findings
        .iter()
        .filter(|f| f.kind == "order_by_format_interpolation")
        .count();
    assert_eq!(
        count, 5,
        "expected 5 order_by_format_interpolation findings, got: {findings:?}"
    );

    // Safe controls: static write!/writeln!/concat! without interpolation, and non-ORDER-BY write!.
    let safe_src = r#"
        use std::fmt::Write;
        pub fn s1(buf: &mut String) {
            let _ = writeln!(buf, "SELECT * FROM items ORDER/*x*/BY id");
        }
        pub fn s2() -> String {
            format!(concat!("SELECT * FROM items ORDER ", "BY id"))
        }
        pub fn s3(buf: &mut String, id: u64) {
            let _ = write!(buf, "SELECT * FROM items WHERE id = {}", id);
        }
    "#;
    let safe_parsed = ParsedSource::parse(safe_src).expect("parse l6 order_by safe");
    let safe_findings = audit_app_state_and_order_by(
        &ex_guard_audit::AuditContext::new(&safe_parsed).with_skip_cfg_test(true),
    );
    assert!(
        safe_findings.is_empty(),
        "expected zero findings for safe write!/concat! controls, got: {safe_findings:?}"
    );
}

#[test]
fn order_by_guard_catches_dynamic_push_str_add_and_add_assign_and_accepts_static_allowlists() {
    let bypass_src = r#"
        pub fn concat_push_str(user_col: &str) -> String {
            let mut sql = String::from("SELECT * FROM items ORDER BY ");
            sql.push_str(user_col);
            sql
        }

        pub fn concat_add_assign(user_col: &str) -> String {
            let mut sql = "SELECT * FROM items ORDER BY ".to_string();
            sql += user_col;
            sql
        }

        pub fn concat_add_op(user_col: &str) -> String {
            "SELECT * FROM items ORDER BY ".to_owned() + user_col
        }

        pub fn concat_ufcs_push_str(user_col: &str) -> String {
            let mut sql = String::from("SELECT * FROM items ORDER BY ");
            String::push_str(&mut sql, user_col);
            sql
        }

        pub fn concat_comment_order_by(user_col: &str) -> String {
            let mut sql = String::from("SELECT * FROM items ORDER/*c*/BY ");
            sql.push_str(user_col);
            sql
        }
    "#;
    let parsed = ParsedSource::parse(bypass_src).expect("parse order_by concat bypasses");
    let findings = audit_app_state_and_order_by(
        &ex_guard_audit::AuditContext::new(&parsed).with_skip_cfg_test(true),
    );
    let concat_count = findings
        .iter()
        .filter(|f| f.kind == "order_by_string_concat")
        .count();
    assert_eq!(
        concat_count, 5,
        "expected 5 order_by_string_concat findings for dynamic concatenation, got: {findings:?}"
    );

    let safe_src = r#"
        const DEFAULT_ORDER: &str = "created_at DESC";

        pub fn static_push_str() -> String {
            let mut sql = String::from("SELECT * FROM items ORDER BY ");
            sql.push_str("id ASC");
            sql
        }

        pub fn const_allowlist_push_str() -> String {
            let mut sql = String::from("SELECT * FROM items ORDER BY ");
            sql.push_str(DEFAULT_ORDER);
            sql
        }

        pub fn static_match_allowlist(sort: &str) -> String {
            let mut sql = String::from("SELECT * FROM items ORDER BY ");
            sql.push_str(match sort {
                "asc" => "id ASC",
                _ => "id DESC",
            });
            sql
        }

        pub fn static_add_op() -> String {
            "SELECT * FROM items ORDER BY ".to_owned() + "id ASC"
        }

        pub fn where_clause_push_str(val: &str) -> String {
            let mut sql = String::from("SELECT * FROM items WHERE tag = ");
            sql.push_str(val);
            sql
        }
    "#;
    let safe_parsed = ParsedSource::parse(safe_src).expect("parse safe order_by concat");
    let safe_findings = audit_app_state_and_order_by(
        &ex_guard_audit::AuditContext::new(&safe_parsed).with_skip_cfg_test(true),
    );
    assert!(
        safe_findings.is_empty(),
        "expected zero findings for static/const ORDER BY concatenation controls, got: {safe_findings:?}"
    );

    let cfg_test_src = r#"
        #[cfg(test)]
        mod tests {
            pub fn test_only_order_by(col: &str) -> String {
                let mut sql = String::from("SELECT * FROM items ORDER BY ");
                sql.push_str(col);
                sql
            }
        }
    "#;
    let cfg_parsed = ParsedSource::parse_preserving_tests(cfg_test_src)
        .expect("parse preserving tests cfg(test) order_by");
    let with_skip = ex_guard_audit::audit_app_state_and_order_by(
        &ex_guard_audit::AuditContext::new(&cfg_parsed).with_skip_cfg_test(true),
    );
    assert!(
        with_skip.is_empty(),
        "expected zero findings when skip_cfg_test=true, got: {with_skip:?}"
    );
    let without_skip = ex_guard_audit::audit_app_state_and_order_by(
        &ex_guard_audit::AuditContext::new(&cfg_parsed).with_skip_cfg_test(false),
    );
    assert_eq!(
        without_skip.len(),
        1,
        "expected 1 finding when skip_cfg_test=false, got: {without_skip:?}"
    );
}
