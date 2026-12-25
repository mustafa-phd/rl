use ex_03_errors_and_macros::AuditFields;

#[derive(AuditFields)]
struct InvalidTuple(u32, &'static str);

fn main() {}
