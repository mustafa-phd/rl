//! اختبارات نظافة المسارات للماكروز الإجرائية تحت `#![no_implicit_prelude]` وتظليل `Some`/`None`.

#![no_implicit_prelude]

use ::level_03_derive::{audit_call, route_table, TypeName};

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
    ::core::assert_eq!(guarded_op_audit_info(), ("hygiene.check", 0));
    ::core::assert_eq!(guarded_op(41), 42);
    ::core::assert_eq!(guarded_op_audit_info(), ("hygiene.check", 1));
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
