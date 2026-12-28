//! Wave 33A regression test for `ex-guard-kit` (Workstream 6):
//! `DrillContract::sealed_typestate` forbids `Default` on the verified wrapper struct.

use ex_guard_kit::DrillContract;

#[test]
fn sealed_typestate_forbids_default_on_wrapper_struct() {
    let contract = DrillContract::new("route.rs").sealed_typestate(
        &["Unverified", "Verified"],
        Some(("RouteState", "sealed::Sealed")),
        "VerifiedRoute",
        &["prefix"],
        false,
    );

    let with_derive_default = r#"
mod sealed {
    pub trait Sealed {}
    impl Sealed for super::Unverified {}
    impl Sealed for super::Verified {}
}
pub struct Unverified(());
pub struct Verified(());
pub trait RouteState: sealed::Sealed {}
impl RouteState for Unverified {}
impl RouteState for Verified {}

#[derive(Default)]
pub struct VerifiedRoute<S: RouteState> {
    prefix: u32,
    _state: core::marker::PhantomData<S>,
}
"#;

    let err = contract
        .verify(with_derive_default)
        .expect_err("wrapper with #[derive(Default)] must be rejected by sealed_typestate");
    assert!(
        err.contains("Default") && err.contains("VerifiedRoute"),
        "error should mention Default on VerifiedRoute, got: {err}"
    );

    let with_impl_default = r#"
mod sealed {
    pub trait Sealed {}
    impl Sealed for super::Unverified {}
    impl Sealed for super::Verified {}
}
pub struct Unverified(());
pub struct Verified(());
pub trait RouteState: sealed::Sealed {}
impl RouteState for Unverified {}
impl RouteState for Verified {}

pub struct VerifiedRoute<S: RouteState> {
    prefix: u32,
    _state: core::marker::PhantomData<S>,
}

impl Default for VerifiedRoute<Verified> {
    fn default() -> Self {
        Self {
            prefix: 0,
            _state: core::marker::PhantomData,
        }
    }
}
"#;

    let err = contract
        .verify(with_impl_default)
        .expect_err("wrapper with `impl Default` must be rejected by sealed_typestate");
    assert!(
        err.contains("Default") && err.contains("VerifiedRoute"),
        "error should mention Default on VerifiedRoute, got: {err}"
    );

    let compliant = r#"
mod sealed {
    pub trait Sealed {}
    impl Sealed for super::Unverified {}
    impl Sealed for super::Verified {}
}
pub struct Unverified(());
pub struct Verified(());
pub trait RouteState: sealed::Sealed {}
impl RouteState for Unverified {}
impl RouteState for Verified {}

pub struct VerifiedRoute<S: RouteState> {
    prefix: u32,
    _state: core::marker::PhantomData<S>,
}
"#;

    contract
        .verify(compliant)
        .expect("compliant sealed typestate wrapper without Default must pass");
}
