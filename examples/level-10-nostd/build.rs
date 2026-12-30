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
            &["struct LineBuf", "impl Write for LineBuf"],
        )
        .with_replacements(&[
            ("struct LineBuf {", "pub(crate) struct LineBuf {"),
            ("buf: [u8; 16],", "pub(crate) buf: [u8; 16],"),
            ("len: usize,", "pub(crate) len: usize,"),
            ("fn as_str(", "pub(crate) fn as_str("),
            ("fn main()", "pub(crate) fn main()"),
        ]),
        SnippetSpec::new(
            "l101_bump_alloc",
            "01-no-std-and-alloc.md",
            &[
                "pub struct BumpAlloc",
                "unsafe impl GlobalAlloc for BumpAlloc",
            ],
        ),
        SnippetSpec::new(
            "l101_ext_verify_frame_demo",
            "01-no-std-and-alloc.md",
            &["fn verify_frame_demo()"],
        )
        .with_replacements(&[(
            "fn verify_frame_demo()",
            "pub(crate) fn verify_frame_demo()",
        )]),
        SnippetSpec::new(
            "l102_batch_ring",
            "02-mmio-volatile-and-interrupts.md",
            &["pub struct BatchRing<const N: usize>", "pub fn push("],
        )
        .with_replacements(&[("#![no_std]\n", "")]),
        SnippetSpec::new(
            "l102b_i2c_mock",
            "02b-embedded-hal-drivers.md",
            &["fn read_temp_raw<B: I2c>", "struct MockI2c"],
        )
        .with_replacements(&[
            ("enum I2cError {", "pub(crate) enum I2cError {"),
            ("trait I2c {", "pub(crate) trait I2c {"),
            ("fn read_temp_raw<", "pub(crate) fn read_temp_raw<"),
            ("struct MockI2c {", "pub(crate) struct MockI2c {"),
            ("expected_addr: u8,", "pub(crate) expected_addr: u8,"),
        ])
        .with_module_and_run_from("assert_eq!(read_temp_raw("),
        SnippetSpec::new(
            "l103_is_valid_fd",
            "03-syscalls-and-sandboxing.md",
            &["fn is_valid_fd("],
        )
        .with_replacements(&[("fn is_valid_fd(", "pub(crate) fn is_valid_fd(")])
        .with_module_and_run_from("let owned: OwnedFd ="),
        SnippetSpec::new(
            "l104_xdp_allow_or_drop",
            "04-ebpf-kernel-observability-aya.md",
            &["fn xdp_allow_or_drop("],
        )
        .with_replacements(&[
            ("enum XdpAction {", "pub(crate) enum XdpAction {"),
            ("fn xdp_allow_or_drop(", "pub(crate) fn xdp_allow_or_drop("),
        ])
        .with_module_and_run_from("assert_eq!(xdp_allow_or_drop("),
        SnippetSpec::new(
            "l104_validate_l4",
            "04-ebpf-kernel-observability-aya.md",
            &["pub fn validate_l4("],
        ),
        SnippetSpec::new(
            "l101_fixed_bytes",
            "01-no-std-and-alloc.md",
            &["struct FixedBytes<const N: usize>"],
        )
        .with_module_and_run_from("let mut store = FixedBytes::<4>::new();"),
        SnippetSpec::new(
            "l101_fixed_vec",
            "01-no-std-and-alloc.md",
            &["struct FixedVec<const N: usize>"],
        )
        .with_module_and_run_from("let mut readings = FixedVec"),
        SnippetSpec::new(
            "l101_bump_slab",
            "01-no-std-and-alloc.md",
            &["struct BumpSlab<const N: usize>"],
        )
        .with_module_and_run_from("let mut slab = BumpSlab"),
        SnippetSpec::new(
            "l102_uart_volatile_ctrl",
            "02-mmio-volatile-and-interrupts.md",
            &["const TX_READY: u32 = 1;", "ptr::read_volatile"],
        )
        .with_replacements(&[("fn main()", "pub(crate) fn main()")]),
        SnippetSpec::new(
            "l102b_output_pin_error",
            "02b-embedded-hal-drivers.md",
            &["pub enum PinError", "pub fn enable_pin"],
        ),
        SnippetSpec::new(
            "l102b_activate_alarm",
            "02b-embedded-hal-drivers.md",
            &["fn activate_alarm", "alarm_high="],
        )
        .with_replacements(&[("fn main()", "pub(crate) fn main()")]),
        SnippetSpec::new(
            "l104_ext_inspect_l2_l4",
            "04-ebpf-kernel-observability-aya.md",
            &["pub fn inspect_l2_l4("],
        ),
    ];

    emit_snippet_modules(&lessons_dir, &out_dir, &specs);
}
