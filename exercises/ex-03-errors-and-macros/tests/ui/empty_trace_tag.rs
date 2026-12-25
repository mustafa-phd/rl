use ex_03_errors_and_macros::trace_tag;

#[trace_tag("   ")]
fn empty_tag_handler() -> u32 {
    42
}

fn main() {
    let _ = empty_tag_handler();
}
