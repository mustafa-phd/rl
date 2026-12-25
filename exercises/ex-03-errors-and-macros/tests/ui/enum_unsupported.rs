use ex_03_errors_and_macros::AuditFields;

#[derive(AuditFields)]
enum InvalidEnum {
    Alpha,
    Beta,
}

fn main() {}
