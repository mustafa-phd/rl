#![cfg(test)]
#![forbid(unsafe_code)]

#[path = "audit_guards/audit_guards_regressions.rs"]
mod audit_guards_regressions;
#[path = "audit_guards/guard_audit_regressions.rs"]
mod guard_audit_regressions;
#[path = "audit_guards/helper_dedup_guard.rs"]
mod helper_dedup_guard;
#[path = "audit_guards/hygiene_primitives_and_registry.rs"]
mod hygiene_primitives_and_registry;
#[path = "audit_guards/poisoned_lock_guard_tests.rs"]
mod poisoned_lock_guard_tests;

use ex_ast_core::ast::ParsedSource;
use ex_guard_audit::{
    TypestateAuditKind, audit_app_state_and_order_by, audit_foreign_mod_ffi,
    audit_safe_raw_ptr_write, audit_typestate,
};

#[test]
fn typestate_pub_mod_sealed_is_not_sealed() {
    let src = r#"
pub mod sealed {
    pub trait Sealed {}
}

pub trait State: sealed::Sealed {}

pub struct Locked;
impl sealed::Sealed for Locked {}
impl State for Locked {}

pub struct Machine<S: State> {
    _state: std::marker::PhantomData<fn() -> S>,
}
"#;
    let parsed = ParsedSource::parse(src).expect("valid Rust");
    let findings = audit_typestate(&{
        let mut _c = ex_guard_audit::AuditContext::new(&parsed)
            .with_typestate_options(false, false)
            .with_skip_cfg_test(false);
        if let Some(_t) = None {
            _c = _c.with_typestate_ctx(_t);
        }
        _c
    });
    assert!(
        findings
            .iter()
            .any(|f| f.kind == TypestateAuditKind::UnsealedStateBound),
        "pub mod sealed must NOT count as sealed; got: {findings:?}"
    );
}

#[test]
fn typestate_private_and_pub_crate_sealed_mods_are_sealed() {
    for vis in ["", "pub(crate) "] {
        let src = format!(
            r#"
{vis}mod sealed {{
    pub trait Sealed {{}}
}}

pub trait State: sealed::Sealed {{}}

pub struct Locked;
impl sealed::Sealed for Locked {{}}
impl State for Locked {{}}

pub struct Machine<S: State> {{
    _state: std::marker::PhantomData<fn() -> S>,
}}
"#
        );
        let parsed = ParsedSource::parse(&src).expect("valid Rust");
        let findings = audit_typestate(&{
            let mut _c = ex_guard_audit::AuditContext::new(&parsed)
                .with_typestate_options(false, false)
                .with_skip_cfg_test(false);
            if let Some(_t) = None {
                _c = _c.with_typestate_ctx(_t);
            }
            _c
        });
        assert!(
            !findings
                .iter()
                .any(|f| f.kind == TypestateAuditKind::UnsealedStateBound),
            "`{vis}mod sealed` must count as sealed; got: {findings:?}"
        );
    }
}

#[test]
fn typestate_recursively_detects_covariant_phantom_data_through_wrappers_and_cycles() {
    let src = r#"
mod sealed { pub trait Sealed {} }
pub trait State: sealed::Sealed {}

type AliasMarker<T> = std::marker::PhantomData<T>;
type Cyclic<T> = Cyclic<T>;

pub struct ViaAlias<S: State> {
    _m: AliasMarker<S>,
}

pub struct ViaTuple<S: State> {
    _m: (std::marker::PhantomData<S>, u8),
}

pub struct ViaArray<S: State> {
    _m: [std::marker::PhantomData<S>; 1],
}

pub struct ViaCycle<S: State> {
    _m: Cyclic<S>,
}
"#;
    let parsed = ParsedSource::parse(src).expect("valid Rust");
    let findings = audit_typestate(&{
        let mut _c = ex_guard_audit::AuditContext::new(&parsed)
            .with_typestate_options(false, false)
            .with_skip_cfg_test(false);
        if let Some(_t) = None {
            _c = _c.with_typestate_ctx(_t);
        }
        _c
    });
    let covariant_items: Vec<&str> = findings
        .iter()
        .filter(|f| f.kind == TypestateAuditKind::CovariantPhantomData)
        .map(|f| f.item_name.as_str())
        .collect();
    assert!(
        covariant_items.contains(&"ViaAlias"),
        "expected CovariantPhantomState on ViaAlias, got: {findings:?}"
    );
    assert!(
        covariant_items.contains(&"ViaTuple"),
        "expected CovariantPhantomState on ViaTuple, got: {findings:?}"
    );
    assert!(
        covariant_items.contains(&"ViaArray"),
        "expected CovariantPhantomState on ViaArray, got: {findings:?}"
    );
}

#[test]
fn raw_secret_audit_resolves_cross_module_two_hop_alias() {
    let src = r#"
mod types {
    pub type SecretBuf = String;
    pub type ApiSecret = SecretBuf;
}

pub struct AppState {
    signing_key: types::ApiSecret,
}
"#;
    let parsed = ParsedSource::parse(src).expect("valid Rust");
    let findings = audit_app_state_and_order_by(
        &ex_guard_audit::AuditContext::new(&parsed).with_skip_cfg_test(true),
    );
    assert!(
        !findings.is_empty(),
        "expected cross-module two-hop raw secret finding, got empty"
    );
}

#[test]
fn safe_raw_ptr_write_catches_shadowed_benign_macro_and_stmt_local() {
    let src = r#"
macro_rules! println {
    ($p:expr, $v:expr) => {
        let _written = unsafe { core::ptr::write($p, $v) };
    };
}

pub fn sneaky_write(p: *mut u8, v: u8) {
    println!(p, v);
}
"#;
    let parsed = ParsedSource::parse(src).expect("valid Rust");
    let findings = audit_safe_raw_ptr_write(
        &ex_guard_audit::AuditContext::new(&parsed).with_skip_cfg_test(false),
    );
    assert!(
        !findings.is_empty(),
        "expected shadowed println! macro doing raw ptr write in Stmt::Local to be flagged"
    );
}

#[test]
fn ffi_audit_scopes_local_types_and_block_locals_by_mod_path() {
    let src = r#"
mod a {
    #[repr(C)]
    pub struct Payload {
        pub x: u32,
    }

    pub extern "C" fn ok_a(p: Payload) -> u32 {
        p.x
    }
}

mod b {
    pub struct Payload {
        pub x: u32,
    }

    pub fn decoy() {
        #[repr(C)]
        struct Payload {
            x: u32,
        }
        let _ = Payload { x: 1 };
    }

    pub extern "C" fn bad_b(p: Payload) -> u32 {
        p.x
    }

    pub extern "C" fn ok_cross_mod(p: crate::a::Payload) -> u32 {
        p.x
    }
}
"#;
    let parsed = ParsedSource::parse(src).expect("valid Rust");
    let findings =
        audit_foreign_mod_ffi(&ex_guard_audit::AuditContext::new(&parsed).with_skip_cfg_test(true));
    let non_repr_fns: Vec<&str> = findings
        .iter()
        .filter(|f| f.kind == "ffi_non_repr_c_type")
        .map(|f| f.item_name.as_str())
        .collect();
    assert!(
        non_repr_fns.contains(&"bad_b"),
        "expected mod b's non-repr-C Payload to be flagged despite mod a and block-local decoy; got: {findings:?}"
    );
    assert!(
        !non_repr_fns.contains(&"ok_a"),
        "mod a's #[repr(C)] Payload must not be flagged; got: {findings:?}"
    );
    assert!(
        !non_repr_fns.contains(&"ok_cross_mod"),
        "crate::a::Payload must resolve to mod a's #[repr(C)] Payload; got: {findings:?}"
    );
}

#[test]
fn session_auth_drift_allows_authoritative_verifier_ctors_but_flags_bypasses() {
    let safe_src = r#"
pub struct ConstantTimePasswordVerifier;
impl ConstantTimePasswordVerifier {
    pub fn new(expected_password: impl Into<String>) -> Result<Self, ()> {
        let _ = expected_password.into();
        Ok(Self)
    }
}

pub struct SessionStore;
impl SessionStore {
    pub fn try_new(expected_password: &str) -> Result<Self, ()> {
        let _ = expected_password;
        Ok(Self)
    }
}
"#;
    let safe_parsed = ParsedSource::parse(safe_src).expect("valid safe verifier ctors");
    let safe_findings =
        ex_guard_audit::audit_session_auth_drift(&ex_guard_audit::AuditContext::new(&safe_parsed));
    assert!(
        safe_findings.is_empty(),
        "authoritative Verifier/Store constructors must not trigger caller_expected_secret_param; got: {safe_findings:?}"
    );

    let bypass_src = r#"
pub struct ConstantTimePasswordVerifier;
impl ConstantTimePasswordVerifier {
    pub fn verify(&self, password: &str, expected_password: &str) -> bool {
        password == expected_password
    }
}

pub struct AuthSession;
impl AuthSession {
    pub fn new(expected_password: &str) -> Result<Self, ()> {
        let _ = expected_password;
        Ok(Self)
    }
}

pub fn new(expected_password: &str) -> Result<bool, ()> {
    Ok(!expected_password.is_empty())
}

pub struct HardenedReleaseGate;
impl HardenedReleaseGate {
    pub fn dispatch_with_secret(&self, expected_token: &[u8], token: &mut [u8]) -> Result<(), ()> {
        let _ = (expected_token, token);
        Ok(())
    }
}
"#;
    let bypass_parsed = ParsedSource::parse(bypass_src).expect("valid bypass cases");
    let bypass_findings = ex_guard_audit::audit_session_auth_drift(
        &ex_guard_audit::AuditContext::new(&bypass_parsed),
    );
    let flagged_fns: Vec<&str> = bypass_findings
        .iter()
        .filter(|f| f.kind == "caller_expected_secret_param")
        .map(|f| f.item_name.as_str())
        .collect();
    assert_eq!(
        flagged_fns.len(),
        4,
        "all 4 non-verifier-ctor expected-secret functions must be flagged; got: {bypass_findings:?}"
    );
    for expected in ["verify", "new", "dispatch_with_secret"] {
        assert!(
            flagged_fns.contains(&expected),
            "expected `{expected}` to be flagged; got: {flagged_fns:?}"
        );
    }
}
