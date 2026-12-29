#![forbid(unsafe_code)]

use std::env;
use std::path::PathBuf;

use rl_snippet_harness::{SnippetSpec, emit_snippet_modules};

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let lessons_dir = manifest_dir.join("../../level-10-os-nostd-and-ebpf");

    let specs = [
        SnippetSpec::new(
            "l101_line_buf",
            "01-no-std-and-alloc.md",
            &["struct LineBuf {"],
        ),
        SnippetSpec::new(
            "l101_bump_alloc",
            "01-no-std-and-alloc.md",
            &[
                "pub struct BumpAlloc {",
                "unsafe impl GlobalAlloc for BumpAlloc",
            ],
        ),
        SnippetSpec::new(
            "l102_batch_ring",
            "02-mmio-volatile-and-interrupts.md",
            &[
                "pub struct BatchRing<const N: usize>",
                "pub fn push(&self, byte: u8)",
            ],
        ),
        SnippetSpec::new(
            "l102b_i2c_mock",
            "02b-embedded-hal-drivers.md",
            &["enum I2cError", "trait I2c"],
        ),
        SnippetSpec::new(
            "l103_is_valid_fd",
            "03-syscalls-and-sandboxing.md",
            &["fn is_valid_fd("],
        ),
        SnippetSpec::new(
            "l104_xdp_allow_or_drop",
            "04-ebpf-kernel-observability-aya.md",
            &["fn xdp_allow_or_drop("],
        ),
        SnippetSpec::new(
            "l104_validate_l4",
            "04-ebpf-kernel-observability-aya.md",
            &["pub fn validate_l4("],
        ),
    ];

    emit_snippet_modules(&lessons_dir, &out_dir, &specs);
}
