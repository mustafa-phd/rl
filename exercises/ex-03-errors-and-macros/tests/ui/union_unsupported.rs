use ex_03_errors_and_macros::AuditFields;

#[derive(AuditFields)]
union InvalidUnion {
    as_u32: u32,
    as_f32: f32,
}

fn main() {}
