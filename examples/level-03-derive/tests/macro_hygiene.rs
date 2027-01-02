//! اختبارات نظافة المسارات للماكروز الإجرائية تحت `#![no_implicit_prelude]` وتظليل `Some`/`None`.

#![cfg(test)]
#![no_implicit_prelude]
#![deny(unused_braces)]

use ::level_03_derive::{TypeName, audit_call, route_table};

#[derive(TypeName)]
struct HygieneReport;

#[derive(TypeName)]
struct GenericHygiene<T>(#[allow(dead_code)] T);

#[audit_call("hygiene.check")]
fn guarded_op(x: u32) -> u32 {
    x + 1
}

fn ping_handler() -> &'static str {
    "pong"
}

fn status_handler() -> &'static str {
    "ready"
}

#[::core::prelude::v1::test]
fn derive_type_name_compiles_without_implicit_prelude() {
    ::core::assert_eq!(HygieneReport::type_name(), "HygieneReport");
    ::core::assert_eq!(GenericHygiene::<u8>::type_name(), "GenericHygiene");
    let _wrapped = GenericHygiene(1u8);
}

#[::core::prelude::v1::test]
fn audit_call_compiles_without_implicit_prelude() {
    const TAG: &str = guarded_op_audit_tag();
    ::core::assert_eq!(TAG, "hygiene.check");
    ::core::assert_eq!(guarded_op(41), 42);
}

#[::core::prelude::v1::test]
fn route_table_compiles_without_implicit_prelude() {
    let router = route_table! {
        GET "/ping" => ping_handler;
        POST "/status" => status_handler;
    };

    ::core::assert_eq!(router("GET", "/ping"), ::core::option::Option::Some("pong"));
    ::core::assert_eq!(
        router("POST", "/status"),
        ::core::option::Option::Some("ready")
    );
    ::core::assert_eq!(router("DELETE", "/ping"), ::core::option::Option::None);
}

#[::core::prelude::v1::test]
fn route_table_resists_local_some_and_none_shadowing() {
    enum ShadowedOption {
        Some(&'static str),
        None,
    }
    use ShadowedOption::{None, Some};

    let shadowed = [Some("not-core-option"), None];
    let first_tag = match &shadowed[0] {
        Some(tag) => *tag,
        None => "",
    };
    ::core::assert_eq!(first_tag, "not-core-option");

    let router = route_table! {
        GET "/ping" => ping_handler;
    };

    ::core::assert_eq!(router("GET", "/ping"), ::core::option::Option::Some("pong"));
    ::core::assert_eq!(router("GET", "/missing"), ::core::option::Option::None);
}

mod shadowed_str {
    #![deny(unused_braces)]

    use ::level_03_derive::{TypeName, audit_call, route_table};

    #[allow(non_camel_case_types, dead_code)]
    type str = u8;

    #[derive(TypeName)]
    pub struct ShadowedReport;

    #[derive(TypeName)]
    pub struct ShadowedGeneric<T>(#[allow(dead_code)] pub T);

    #[audit_call("shadowed.value")]
    pub fn value_op(x: u32) -> u32 {
        x + 1
    }

    #[audit_call("shadowed.empty")]
    pub fn empty_op() {}

    #[audit_call("shadowed.multi")]
    pub fn multi_stmt_op(x: u32) -> u32 {
        let doubled = x * 2;
        doubled + 1
    }

    #[audit_call("shadowed.async")]
    pub async fn async_op(x: u32) -> u32 {
        x + 2
    }

    fn health_handler() -> &'static ::core::primitive::str {
        "ok"
    }

    pub fn dispatch(
        method: &::core::primitive::str,
        path: &::core::primitive::str,
    ) -> ::core::option::Option<&'static ::core::primitive::str> {
        let router = route_table! {
            GET "/health" => health_handler;
        };
        router(method, path)
    }
}

#[::core::prelude::v1::test]
fn macros_resist_str_shadowing_and_unused_braces() {
    ::core::assert_eq!(shadowed_str::ShadowedReport::type_name(), "ShadowedReport");
    ::core::assert_eq!(
        shadowed_str::ShadowedGeneric::<u16>::type_name(),
        "ShadowedGeneric"
    );
    let _generic = shadowed_str::ShadowedGeneric(7u16);

    ::core::assert_eq!(shadowed_str::value_op_audit_tag(), "shadowed.value");
    ::core::assert_eq!(shadowed_str::value_op(41), 42);

    ::core::assert_eq!(shadowed_str::empty_op_audit_tag(), "shadowed.empty");
    shadowed_str::empty_op();

    ::core::assert_eq!(shadowed_str::multi_stmt_op_audit_tag(), "shadowed.multi");
    ::core::assert_eq!(shadowed_str::multi_stmt_op(20), 41);

    ::core::assert_eq!(shadowed_str::async_op_audit_tag(), "shadowed.async");
    let waker = ::core::task::Waker::noop();
    let mut cx = ::core::task::Context::from_waker(waker);
    let fut = ::core::pin::pin!(shadowed_str::async_op(40));
    ::core::assert_eq!(
        ::core::future::Future::poll(fut, &mut cx),
        ::core::task::Poll::Ready(42)
    );

    ::core::assert_eq!(
        shadowed_str::dispatch("GET", "/health"),
        ::core::option::Option::Some("ok")
    );
    ::core::assert_eq!(
        shadowed_str::dispatch("POST", "/health"),
        ::core::option::Option::None
    );
}
