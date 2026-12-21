//! اختبارات التكامل للماكروز الإجرائية الثلاثة: `#[derive(TypeName)]` و `#[audit_call]` و `route_table!`.

use level_03_derive::{audit_call, route_table, TypeName};

#[derive(TypeName)]
struct AuditReport;

#[derive(TypeName)]
enum LogLevel {
    Info,
    Error,
}

#[derive(TypeName)]
struct Envelope<T>(#[allow(dead_code)] T);

#[audit_call("auth.login")]
fn verify_token(token: &str) -> bool {
    token == "s3cr3t"
}

fn health_handler() -> &'static str {
    "ok"
}

fn login_handler() -> &'static str {
    "issued"
}

#[test]
fn derives_type_name_for_struct_enum_and_generic() {
    assert_eq!(AuditReport::type_name(), "AuditReport");
    assert_eq!(LogLevel::type_name(), "LogLevel");
    assert_eq!(Envelope::<u32>::type_name(), "Envelope");

    let _levels = [LogLevel::Info, LogLevel::Error];
    let _wrapped = Envelope(42u32);
}

#[test]
fn audit_call_attribute_preserves_signature_and_behavior() {
    assert!(verify_token("s3cr3t"));
    assert!(!verify_token("wrong"));
}

#[test]
fn route_table_function_like_macro_dispatches_routes() {
    let router = route_table! {
        GET "/health" => health_handler;
        POST "/login" => login_handler;
    };

    assert_eq!(router("GET", "/health"), Some("ok"));
    assert_eq!(router("POST", "/login"), Some("issued"));
    assert_eq!(router("DELETE", "/health"), None);
}
