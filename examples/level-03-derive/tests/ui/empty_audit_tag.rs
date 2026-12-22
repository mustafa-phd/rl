use level_03_derive::audit_call;

#[audit_call("")]
fn sensitive_op() -> u32 {
    42
}

fn main() {
    let _ = sensitive_op();
}
