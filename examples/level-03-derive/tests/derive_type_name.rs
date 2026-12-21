//! اختبارات التكامل لماكرو الاشتقاق `#[derive(TypeName)]`.

use level_03_derive::TypeName;

#[derive(TypeName)]
struct AuditReport;

#[derive(TypeName)]
enum LogLevel {
    Info,
    Error,
}

#[derive(TypeName)]
struct Envelope<T>(#[allow(dead_code)] T);

#[test]
fn derives_type_name_for_struct_enum_and_generic() {
    assert_eq!(AuditReport::type_name(), "AuditReport");
    assert_eq!(LogLevel::type_name(), "LogLevel");
    assert_eq!(Envelope::<u32>::type_name(), "Envelope");

    let _levels = [LogLevel::Info, LogLevel::Error];
    let _wrapped = Envelope(42u32);
}
