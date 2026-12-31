#![forbid(unsafe_code)]

use std::env;
use std::path::PathBuf;

use rl_snippet_harness::{SnippetSpec, emit_snippet_modules};

mod build_specs {
    pub(crate) mod external_and_extra;
}

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let lessons_dir = manifest_dir.join("../../level-10-os-nostd-and-ebpf");

    let mut specs = core_specs();
    specs.extend(extended_specs());
    specs.extend(build_specs::external_and_extra::extra_specs());
    emit_snippet_modules(&lessons_dir, &out_dir, &specs);
}

fn core_specs() -> Vec<SnippetSpec<'static>> {
    vec![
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
        .with_replacements(&[
            (
                "#[test]\nfn verify_frame_demo()",
                "pub(crate) fn verify_frame_demo() -> usize",
            ),
            (
                "assert_eq!(size_of::<PhantomData<fn() -> Verified>>(), 0);",
                "assert_eq!(size_of::<PhantomData<fn() -> Verified>>(), 0);\n    ok.payload().len()",
            ),
        ]),
        SnippetSpec::new(
            "l101_sensor_sample",
            "01-no-std-and-alloc.md",
            &["pub struct SensorSample {", "pub milli_c: i32,"],
        )
        .with_replacements(&[("#![no_std]\n", "")]),
        SnippetSpec::new(
            "l101_next_aligned_slot",
            "01-no-std-and-alloc.md",
            &["pub fn next_aligned_slot("],
        )
        .with_replacements(&[("#![no_std]\n", "")]),
        SnippetSpec::new(
            "l102_batch_ring",
            "02-mmio-volatile-and-interrupts.md",
            &["pub struct BatchRing<const N: usize>", "pub fn push("],
        )
        .with_replacements(&[("#![no_std]\n", "")]),
        SnippetSpec::new(
            "l102_tx_ready_mask",
            "02-mmio-volatile-and-interrupts.md",
            &["const TX_READY: u32 = 1 << 0;", "let ctrl = TX_READY | ENABLE_IRQ;"],
        )
        .with_run_fn_return("ctrl", "u32"),
        SnippetSpec::new(
            "l102_hw_reg",
            "02-mmio-volatile-and-interrupts.md",
            &["pub struct HwReg<T>(core::cell::UnsafeCell<T>);", "pub const fn new(init: T)"],
        ),
        SnippetSpec::new(
            "l102_volatile_byte",
            "02-mmio-volatile-and-interrupts.md",
            &["let mut reg = 0u8;", "core::ptr::write_volatile(reg_ptr, b'A');"],
        )
        .with_run_fn_return("reg", "u8"),
        SnippetSpec::new(
            "l102_hw_cell",
            "02-mmio-volatile-and-interrupts.md",
            &["pub struct HwCell<T: MmioWord, M>("],
        )
        .with_replacements(&[
            (
                "core::cell::UnsafeCell<T>,",
                "pub(crate) core::cell::UnsafeCell<T>,",
            ),
            (
                "core::marker::PhantomData<fn() -> M>,",
                "pub(crate) core::marker::PhantomData<fn() -> M>,",
            ),
        ]),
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
            "l102b_gauge_error",
            "02b-embedded-hal-drivers.md",
            &["pub enum GaugeError<S, P> {", "pub struct PressureGauge<S, P> {"],
        ),
        SnippetSpec::new(
            "l102b_mock_delay",
            "02b-embedded-hal-drivers.md",
            &["fn delay_ms_10_000_accumulates_full_ten_seconds()"],
        )
        .with_replacements(&[
            (
                "#[test]\nfn delay_ms_10_000_accumulates_full_ten_seconds()",
                "pub(crate) fn delay_ms_10_000_accumulates_full_ten_seconds() -> u64",
            ),
            (
                "assert_eq!(timer.0, 10_000_000_000);",
                "assert_eq!(timer.0, 10_000_000_000);\n    timer.0",
            ),
        ]),
        SnippetSpec::new(
            "l102b_led_low",
            "02b-embedded-hal-drivers.md",
            &["struct Led(bool);", "led.set_low();"],
        )
        .with_run_fn_return("led.0", "bool"),
    ]
}

fn extended_specs() -> Vec<SnippetSpec<'static>> {
    vec![
        SnippetSpec::new(
            "l103_is_valid_fd",
            "03-syscalls-and-sandboxing.md",
            &["fn is_valid_fd("],
        )
        .with_replacements(&[("fn is_valid_fd(", "pub(crate) fn is_valid_fd(")])
        .with_module_and_run_from("let owned: OwnedFd ="),
        SnippetSpec::new(
            "l103_syscall_allowlist",
            "03-syscalls-and-sandboxing.md",
            &["const ALLOWED: &[Syscall] = &[Syscall::Read, Syscall::Write];"],
        )
        .with_replacements(&[
            ("fn main()", "pub(crate) fn main() -> (bool, bool)"),
            (
                "println!(\"Read={can_read} | Execve={can_exec}\");",
                "println!(\"Read={can_read} | Execve={can_exec}\");\n    (can_read, can_exec)",
            ),
        ]),
        SnippetSpec::new(
            "l103_safe_relative_join",
            "03-syscalls-and-sandboxing.md",
            &["fn safe_relative_join(base: &str, user_path: &str) -> Option<String> {"],
        )
        .with_run_fn_return("(ok, bad)", "(Option<String>, Option<String>)"),
        SnippetSpec::new(
            "l103_sandbox_worker",
            "03-syscalls-and-sandboxing.md",
            &["pub struct BootstrapPolicy(());", "pub fn run_worker("],
        )
        .with_run_fn_return(
            "sandbox::run_worker(&sandbox::BOOT.drop_privileges())",
            "bool",
        ),
        SnippetSpec::new(
            "l103_aarch64_policy",
            "03-syscalls-and-sandboxing.md",
            &["pub enum CpuArch {", "pub fn check_aarch64_policy("],
        ),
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
            "l104_read_be_u16",
            "04-ebpf-kernel-observability-aya.md",
            &["fn read_be_u16(packet: &[u8], offset: usize) -> Option<u16> {"],
        )
        .with_replacements(&[
            ("fn read_be_u16(", "pub(crate) fn read_be_u16("),
            ("fn main()", "pub(crate) fn main()"),
        ]),
        SnippetSpec::new(
            "l104_ring_drop_counter",
            "04-ebpf-kernel-observability-aya.md",
            &["for pid in 100..104 {", "dropped += 1;"],
        )
        .with_run_fn_return("(buf, dropped)", "(Vec<i32>, u32)"),
        SnippetSpec::new(
            "l104_parse_ipv6",
            "04-ebpf-kernel-observability-aya.md",
            &["pub fn parse_ipv6(buf: &[u8], mut next_header: u8)"],
        ),
        SnippetSpec::new(
            "l101_fixed_bytes",
            "01-no-std-and-alloc.md",
            &["struct FixedBytes<const N: usize>"],
        )
        .with_run_fn_return(
            "(&store.buf[..store.used] == b\"O\", store.used)",
            "(bool, usize)",
        ),
        SnippetSpec::new(
            "l101_fixed_vec",
            "01-no-std-and-alloc.md",
            &["struct FixedVec<const N: usize>"],
        )
        .with_run_fn_return(
            "(&readings.buf[..readings.len] == &[42, 99], readings.len)",
            "(bool, usize)",
        ),
        SnippetSpec::new(
            "l101_bump_slab",
            "01-no-std-and-alloc.md",
            &["struct BumpSlab<const N: usize>"],
        )
        .with_run_fn_return("(got, slab.cursor)", "([bool; 4], usize)"),
        SnippetSpec::new(
            "l102_uart_volatile_ctrl",
            "02-mmio-volatile-and-interrupts.md",
            &["const TX_READY: u32 = 1;", "ptr::read_volatile"],
        )
        .with_replacements(&[
            ("fn main()", "pub(crate) fn main() -> u32"),
            (
                "println!(\"UART CTRL = {val:#06b}\");",
                "println!(\"UART CTRL = {val:#06b}\");\n    val",
            ),
        ]),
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
        .with_replacements(&[
            ("fn main()", "pub(crate) fn main() -> bool"),
            (
                "println!(\"alarm_high={}\", activate_alarm(false));",
                "activate_alarm(false)",
            ),
        ]),
        SnippetSpec::new(
            "l104_ext_inspect_l2_l4",
            "04-ebpf-kernel-observability-aya.md",
            &["pub fn inspect_l2_l4("],
        ),
    ]
}
