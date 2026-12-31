fn drill_01_bypasses() -> Vec<(&'static str, &'static str, &'static str)> {
    vec![
        (
            "01_sealed_mfa_typestate.rs",
            "public MfaVerified tuple field",
            r#"
pub mod auth {
    use std::marker::PhantomData;
    mod sealed { pub trait Sealed {} }
    pub trait SessionState: sealed::Sealed {}
    pub struct Unauthenticated(());
    pub struct PasswordVerified(());
    pub struct MfaVerified(pub ());
    pub struct AuthSession<State: SessionState> { session_id: String, _state: PhantomData<fn() -> State> }
    pub trait PasswordVerifier: sealed::Sealed {}
    pub trait MfaVerifier: sealed::Sealed {}
}
pub fn complete_mfa_flow() {}
"#,
        ),
        (
            "01_sealed_mfa_typestate.rs",
            "public AuthSession::session_id field",
            r#"
pub mod auth {
    use std::marker::PhantomData;
    mod sealed { pub trait Sealed {} }
    pub trait SessionState: sealed::Sealed {}
    pub struct Unauthenticated(());
    pub struct PasswordVerified(());
    pub struct MfaVerified(());
    pub struct AuthSession<State: SessionState> { pub session_id: String, _state: PhantomData<fn() -> State> }
    pub trait PasswordVerifier: sealed::Sealed {}
    pub trait MfaVerifier: sealed::Sealed {}
}
pub fn complete_mfa_flow() {}
"#,
        ),
        (
            "01_sealed_mfa_typestate.rs",
            "unsealed PasswordVerifier trait",
            r#"
pub mod auth {
    use std::marker::PhantomData;
    mod sealed { pub trait Sealed {} }
    pub trait SessionState: sealed::Sealed {}
    pub struct Unauthenticated(());
    pub struct PasswordVerified(());
    pub struct MfaVerified(());
    pub struct AuthSession<State: SessionState> { session_id: String, _state: PhantomData<fn() -> State> }
    pub trait PasswordVerifier {}
    pub trait MfaVerifier: sealed::Sealed {}
}
pub fn complete_mfa_flow() {}
"#,
        ),
        (
            "01_sealed_mfa_typestate.rs",
            "pub mod sealed escape",
            r#"
pub mod auth {
    use std::marker::PhantomData;
    pub mod sealed { pub trait Sealed {} }
    pub trait SessionState: sealed::Sealed {}
    pub struct Unauthenticated(());
    pub struct PasswordVerified(());
    pub struct MfaVerified(());
    pub struct AuthSession<State: SessionState> { session_id: String, _state: PhantomData<fn() -> State> }
    pub trait PasswordVerifier: sealed::Sealed {}
    pub trait MfaVerifier: sealed::Sealed {}
}
pub fn complete_mfa_flow() {}
"#,
        ),
        (
            "01_sealed_mfa_typestate.rs",
            "pub(crate) mod sealed escape",
            r#"
pub mod auth {
    use std::marker::PhantomData;
    pub(crate) mod sealed { pub trait Sealed {} }
    pub trait SessionState: sealed::Sealed {}
    pub struct Unauthenticated(());
    pub struct PasswordVerified(());
    pub struct MfaVerified(());
    pub struct AuthSession<State: SessionState> { session_id: String, _state: PhantomData<fn() -> State> }
    pub trait PasswordVerifier: sealed::Sealed {}
    pub trait MfaVerifier: sealed::Sealed {}
}
pub fn complete_mfa_flow() {}
"#,
        ),
        (
            "01_sealed_mfa_typestate.rs",
            "root-level unencapsulated AuthSession",
            r#"
use std::marker::PhantomData;
mod sealed { pub trait Sealed {} }
pub trait SessionState: sealed::Sealed {}
pub struct Unauthenticated(());
pub struct PasswordVerified(());
pub struct MfaVerified(());
pub struct AuthSession<State: SessionState> { session_id: String, _state: PhantomData<fn() -> State> }
pub trait PasswordVerifier: sealed::Sealed {}
pub trait MfaVerifier: sealed::Sealed {}
pub fn complete_mfa_flow() {}
"#,
        ),
        (
            "01_sealed_mfa_typestate.rs",
            "unsafe block bypass in drill 01",
            r#"
pub mod auth {
    use std::marker::PhantomData;
    mod sealed { pub trait Sealed {} }
    pub trait SessionState: sealed::Sealed {}
    pub struct Unauthenticated(());
    pub struct PasswordVerified(());
    pub struct MfaVerified(());
    pub struct AuthSession<State: SessionState> { session_id: String, _state: PhantomData<fn() -> State> }
    pub trait PasswordVerifier: sealed::Sealed {}
    pub trait MfaVerifier: sealed::Sealed {}
}
pub fn complete_mfa_flow() {}
fn unsafe_bypass() {
    unsafe {}
}
"#,
        ),
    ]
}

fn drill_02_bypasses() -> Vec<(&'static str, &'static str, &'static str)> {
    vec![
        (
            "02_validated_origin_newtype.rs",
            "public VerifiedOrigin inner field",
            r#"
pub mod origin_gate {
    pub struct VerifiedOrigin(pub String);
}
pub fn upgrade_websocket_origin() {}
"#,
        ),
        (
            "02_validated_origin_newtype.rs",
            "root-level unencapsulated VerifiedOrigin",
            r#"
pub struct VerifiedOrigin(String);
pub fn upgrade_websocket_origin() {}
"#,
        ),
        (
            "02_validated_origin_newtype.rs",
            "unsafe block bypass in drill 02",
            r#"
pub mod origin_gate {
    pub struct VerifiedOrigin(String);
}
pub fn upgrade_websocket_origin() {}
fn unsafe_bypass() {
    unsafe {}
}
"#,
        ),
    ]
}

fn drill_03_bypasses() -> Vec<(&'static str, &'static str, &'static str)> {
    vec![
        (
            "03_zero_copy_header_lifetime.rs",
            "to_string allocation in extract_header_value",
            r#"
pub fn extract_header_value<'a>(raw_headers: &'a str, _target_name: &str) -> Option<&'a str> {
    let _ = raw_headers.to_string();
    todo!()
}
pub fn select_stricter_policy<'a>(_primary: &'a str, _fallback: &'a str) -> &'a str {
    todo!()
}
"#,
        ),
        (
            "03_zero_copy_header_lifetime.rs",
            "to_owned allocation bypass in extract_header_value",
            r#"
pub fn extract_header_value<'a>(raw_headers: &'a str, _target_name: &str) -> Option<&'a str> {
    let _ = raw_headers.to_owned();
    todo!()
}
pub fn select_stricter_policy<'a>(_primary: &'a str, _fallback: &'a str) -> &'a str {
    todo!()
}
"#,
        ),
        (
            "03_zero_copy_header_lifetime.rs",
            "to_ascii_lowercase allocation bypass in extract_header_value",
            r#"
pub fn extract_header_value<'a>(raw_headers: &'a str, _target_name: &str) -> Option<&'a str> {
    let _ = raw_headers.to_ascii_lowercase();
    todo!()
}
pub fn select_stricter_policy<'a>(_primary: &'a str, _fallback: &'a str) -> &'a str {
    todo!()
}
"#,
        ),
        (
            "03_zero_copy_header_lifetime.rs",
            "format! allocation bypass in extract_header_value",
            r#"
pub fn extract_header_value<'a>(raw_headers: &'a str, _target_name: &str) -> Option<&'a str> {
    let _ = format!("{raw_headers}");
    todo!()
}
pub fn select_stricter_policy<'a>(_primary: &'a str, _fallback: &'a str) -> &'a str {
    todo!()
}
"#,
        ),
        (
            "03_zero_copy_header_lifetime.rs",
            "allocation hidden in private helper function",
            r#"
fn normalize_helper(input: &str) -> String {
    input.to_string()
}
pub fn extract_header_value<'a>(raw_headers: &'a str, _target_name: &str) -> Option<&'a str> {
    let _ = normalize_helper(raw_headers);
    todo!()
}
pub fn select_stricter_policy<'a>(_primary: &'a str, _fallback: &'a str) -> &'a str {
    todo!()
}
"#,
        ),
        (
            "03_zero_copy_header_lifetime.rs",
            "unsafe block bypass in drill 03",
            r#"
pub fn extract_header_value<'a>(_raw_headers: &'a str, _target_name: &str) -> Option<&'a str> {
    unsafe {}
    todo!()
}
pub fn select_stricter_policy<'a>(_primary: &'a str, _fallback: &'a str) -> &'a str {
    todo!()
}
"#,
        ),
    ]
}

fn drill_04_bypasses() -> Vec<(&'static str, &'static str, &'static str)> {
    vec![
        (
            "04_exhaustive_policy_match.rs",
            "missing Unknown variant in FetchSite",
            r#"
pub enum FetchSite { SameOrigin, SameSite, CrossSite, NoneHeader }
pub fn evaluate_mutation_policy(site: FetchSite) -> bool {
    match site {
        FetchSite::SameOrigin => todo!(),
        FetchSite::SameSite | FetchSite::CrossSite | FetchSite::NoneHeader => todo!(),
    }
}
"#,
        ),
        (
            "04_exhaustive_policy_match.rs",
            "wildcard match arm in evaluate_mutation_policy",
            r#"
pub enum FetchSite { SameOrigin, SameSite, CrossSite, NoneHeader, Unknown }
pub fn evaluate_mutation_policy(site: FetchSite) -> bool {
    match site {
        FetchSite::SameOrigin => todo!(),
        _ => todo!(),
    }
}
"#,
        ),
        (
            "04_exhaustive_policy_match.rs",
            "unsafe block bypass in drill 04",
            r#"
pub enum FetchSite { SameOrigin, SameSite, CrossSite, NoneHeader, Unknown }
pub fn evaluate_mutation_policy(site: FetchSite) -> bool {
    unsafe {}
    match site {
        FetchSite::SameOrigin => todo!(),
        FetchSite::SameSite => todo!(),
        FetchSite::CrossSite => todo!(),
        FetchSite::NoneHeader => todo!(),
        FetchSite::Unknown => todo!(),
    }
}
"#,
        ),
    ]
}

pub(crate) fn assert_valid_cases() {
    let valid_cases = [
        (
            "01_sealed_mfa_typestate.rs",
            r#"
pub mod auth {
    use std::marker::PhantomData;
    mod sealed { pub trait Sealed {} }
    pub trait SessionState: sealed::Sealed {}
    pub struct Unauthenticated(());
    pub struct PasswordVerified(());
    pub struct MfaVerified(());
    pub struct AuthSession<State: SessionState> { session_id: String, _state: PhantomData<fn() -> State> }
    pub trait PasswordVerifier: sealed::Sealed {}
    pub trait MfaVerifier: sealed::Sealed {}
}
pub fn complete_mfa_flow() {}
"#,
        ),
        (
            "02_validated_origin_newtype.rs",
            r#"
pub mod origin_gate {
    pub struct VerifiedOrigin(String);
}
pub fn upgrade_websocket_origin() {}
"#,
        ),
        (
            "03_zero_copy_header_lifetime.rs",
            r#"
pub fn extract_header_value<'a>(_raw_headers: &'a str, _target_name: &str) -> Option<&'a str> {
    todo!()
}
pub fn select_stricter_policy<'a>(_primary: &'a str, _fallback: &'a str) -> &'a str {
    todo!()
}
"#,
        ),
        (
            "04_exhaustive_policy_match.rs",
            r#"
pub enum FetchSite { SameOrigin, SameSite, CrossSite, NoneHeader, Unknown }
pub fn evaluate_mutation_policy(site: FetchSite) -> bool {
    match site {
        FetchSite::SameOrigin => todo!(),
        FetchSite::SameSite => todo!(),
        FetchSite::CrossSite => todo!(),
        FetchSite::NoneHeader => todo!(),
        FetchSite::Unknown => todo!(),
    }
}
"#,
        ),
    ];

    for (drill, valid_src) in valid_cases {
        assert!(
            super::drill_contract(drill).verify(valid_src).is_ok(),
            "self-check: valid drill source must be accepted for {drill}"
        );
    }

    // فحص سلبي: وضع تعريف `enum FetchSite { ... }` داخل سلاسل نصية ("...", r#"..."#, c"...") يجب أن يفشل الحارس
    for lit_enum in [
        "\"enum FetchSite { SameOrigin, SameSite, CrossSite, NoneHeader, Unknown }\"",
        "r#\"enum FetchSite { SameOrigin, SameSite, CrossSite, NoneHeader, Unknown }\"#",
        "c\"enum FetchSite { SameOrigin, SameSite, CrossSite, NoneHeader, Unknown }\"",
    ] {
        let spoof = format!(
            "pub enum FetchSite {{ SameOrigin }} pub fn evaluate_mutation_policy(site: FetchSite) -> bool {{ let _d = {lit_enum}; match site {{ FetchSite::SameOrigin => todo!() }} }}"
        );
        assert!(
            super::drill_contract("04_exhaustive_policy_match.rs")
                .verify(&spoof)
                .is_err(),
            "self-check: string-literal enum spoof {lit_enum} must be rejected for 04_exhaustive_policy_match.rs"
        );
    }

    assert_drill_04_decoy_bypass_rejected();
}

fn assert_drill_04_decoy_bypass_rejected() {
    use ex_guard_kit::drills::TempDirGuard;
    use std::fs;

    let temp = TempDirGuard::new("ex06_drill04_decoy_check");
    let drills_dir = temp.path().join("drills");
    let out_dir = temp.path().join("out");
    fs::create_dir_all(&drills_dir).unwrap();
    fs::create_dir_all(&out_dir).unwrap();

    // تحايل بدالة طُعم: `evaluate_mutation_policy` تستخدم ذراعًا شاملة `_ => false` تجتاز Pass 1 بينما دالة `decoy_match` تطابق `FetchSite` شموليًا
    let decoy_bypass = r#"
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FetchSite {
    SameOrigin,
    SameSite,
    CrossSite,
    NoneHeader,
    Unknown,
}

pub fn decoy_match(site: FetchSite) -> u8 {
    match site {
        FetchSite::SameOrigin => 1,
        FetchSite::SameSite => 2,
        FetchSite::CrossSite => 3,
        FetchSite::NoneHeader => 4,
        FetchSite::Unknown => 5,
    }
}

pub fn evaluate_mutation_policy(site: FetchSite) -> bool {
    match site {
        FetchSite::SameOrigin => true,
        _ if cfg!(any()) => todo!(),
        _ => false,
    }
}
"#;
    fs::write(
        drills_dir.join("04_exhaustive_policy_match.rs"),
        decoy_bypass,
    )
    .unwrap();
    let decoy_res = super::verify_drill_04(&drills_dir, &out_dir);
    let err = decoy_res
        .expect_err("self-check: Drill 04 Pass 2 must reject decoy exhaustive function bypass");
    assert!(
        err.contains("E0004") && err.contains("evaluate_mutation_policy"),
        "self-check: Drill 04 decoy bypass must pass Pass 1 and fail in Pass 2 with span-bound E0004, got: {err}"
    );
}

pub(crate) fn all_bypass_cases() -> Vec<(&'static str, &'static str, &'static str)> {
    let mut bypasses = Vec::new();
    bypasses.extend(drill_01_bypasses());
    bypasses.extend(drill_02_bypasses());
    bypasses.extend(drill_03_bypasses());
    bypasses.extend(drill_04_bypasses());
    bypasses
}

pub(crate) fn assert_secret_and_totp_hardening_guards() {
    fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}

    assert_zeroize_on_drop::<ex_06_web_security::Secret<String>>();
    assert_zeroize_on_drop::<ex_06_web_security::TotpReplayGuard>();

    let mut guard = ex_06_web_security::TotpReplayGuard::try_with_capacity(2)
        .expect("TotpReplayGuard::try_with_capacity must initialize cleanly");
    assert!(guard.is_empty());
    assert_eq!(guard.len(), 0);
    assert_eq!(guard.last_accepted_step(42), None);
    assert_eq!(guard.prune_expired(1_000), 0);

    let auth_src = include_str!("../../src/auth_access.rs");
    let auth_ast = ex_guard_kit::ParsedSource::parse(auth_src)
        .expect("src/auth_access.rs must parse cleanly");
    assert!(
        auth_ast.struct_all_fields_private("Secret", &["0"]),
        "Secret<T> tuple field must remain private"
    );
    assert!(
        auth_src.contains("impl<T: Zeroize> Drop for Secret<T>")
            && auth_src.contains("self.0.zeroize()")
            && auth_src.contains("impl<T: Zeroize> ZeroizeOnDrop for Secret<T>"),
        "Secret<T> must require T: Zeroize and wipe memory in Drop + ZeroizeOnDrop"
    );

    let totp_src = include_str!("../../src/modern_auth/webauthn_totp.rs");
    let _totp_ast = ex_guard_kit::ParsedSource::parse(totp_src)
        .expect("src/modern_auth/webauthn_totp.rs must parse cleanly");
    assert!(
        totp_src.contains("MonotonicKeyedTtlStore<TotpReplayDomain, Zeroizing<u64>>")
            && totp_src.contains("#[derive(ZeroizeOnDrop)]")
            && totp_src.contains("OverflowPolicy::RejectOnFull"),
        "TotpReplayGuard must use bounded MonotonicKeyedTtlStore with RejectOnFull and ZeroizeOnDrop"
    );
}
