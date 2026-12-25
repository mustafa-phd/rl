use ex_03_errors_and_macros::trace_tag;

#[trace_tag("level3.invalid.target")]
struct NotAFunction {
    id: u32,
}

fn main() {
    let _ = NotAFunction { id: 1 };
}
