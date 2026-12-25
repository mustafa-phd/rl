use ex_03_errors_and_macros::{AuditFields, trace_tag};

#[derive(AuditFields)]
#[allow(dead_code)]
struct ValidEvent {
    id: u64,
    r#type: &'static str,
}

#[derive(AuditFields)]
struct EmptyEvent {}

#[trace_tag("level3.ui.valid")]
fn valid_handler(x: u32) -> u32 {
    x + 1
}

fn main() {
    let _names: fn() -> &'static [&'static str] = ValidEvent::field_names;
    let _count: fn() -> usize = ValidEvent::field_count;
    let _empty_names: fn() -> &'static [&'static str] = EmptyEvent::field_names;
    let _empty_count: fn() -> usize = EmptyEvent::field_count;
    let _tag: fn() -> &'static str = valid_handler_tag;
    let _ = valid_handler(1);
}
