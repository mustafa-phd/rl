use level_03_derive::audit_call;

#[audit_call("const.op")]
const fn forbidden_const() -> u32 {
    42
}

fn main() {
    let _ = forbidden_const();
}
