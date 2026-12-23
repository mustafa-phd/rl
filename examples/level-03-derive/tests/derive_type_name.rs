//! اختبارات التكامل للماكروز الإجرائية الثلاثة: `#[derive(TypeName)]` و `#[audit_call]` و `route_table!`.

use level_03_derive::{TypeName, audit_call, route_table};

#[derive(TypeName)]
struct AuditReport;

#[derive(TypeName)]
enum LogLevel {
    Info,
    Error,
}

#[derive(TypeName)]
struct Envelope<T>(#[allow(dead_code)] T);

#[derive(TypeName)]
struct BorrowedEnvelope<'a, T>
where
    T: Clone,
{
    #[allow(dead_code)]
    item: &'a T,
}

#[derive(TypeName)]
enum BorrowedEvent<'a, T>
where
    T: std::fmt::Debug,
{
    Payload(#[allow(dead_code)] &'a T),
    Empty,
}

#[derive(TypeName)]
#[allow(non_camel_case_types)]
struct r#type;

#[audit_call("auth.login")]
fn verify_token(token: &str) -> bool {
    token == "s3cr3t"
}

#[audit_call("cfg.enabled")]
#[cfg(test)]
fn cfg_enabled_op() -> u8 {
    7
}

#[audit_call("cfg.disabled")]
#[cfg(any())]
fn cfg_disabled_op() -> u8 {
    compile_error!("يجب ألا يُترجم هذا المسار تحت #[cfg(any())]")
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
    assert_eq!(
        BorrowedEnvelope::<'_, String>::type_name(),
        "BorrowedEnvelope"
    );
    assert_eq!(BorrowedEvent::<'_, u32>::type_name(), "BorrowedEvent");
    assert_eq!(r#type::type_name(), "type");

    let _levels = [LogLevel::Info, LogLevel::Error];
    let _wrapped = Envelope(42u32);
    let label = String::from("ok");
    let _borrowed = BorrowedEnvelope { item: &label };
    let code = 200u32;
    let _events = [BorrowedEvent::Payload(&code), BorrowedEvent::Empty];
}

#[test]
fn audit_call_attribute_preserves_signature_and_records_tag_and_count() {
    assert_eq!(verify_token_audit_info(), ("auth.login", 0));
    assert!(verify_token("s3cr3t"));
    assert_eq!(verify_token_audit_info(), ("auth.login", 1));
    assert!(!verify_token("wrong"));
    assert_eq!(verify_token_audit_info(), ("auth.login", 2));
}

#[test]
fn audit_call_propagates_cfg_attributes_without_counter_sharing() {
    // كل اختبار يستخدم دالته الخاصة لتفادي تسابق العدّاد العام أثناء التشغيل المتوازي للاختبارات.
    assert_eq!(cfg_enabled_op_audit_info(), ("cfg.enabled", 0));
    assert_eq!(cfg_enabled_op(), 7);
    assert_eq!(cfg_enabled_op_audit_info(), ("cfg.enabled", 1));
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
