use rl_snippet_harness::SnippetSpec;

pub(crate) fn extra_specs() -> Vec<SnippetSpec<'static>> {
    let mut specs = extra_specs_part1();
    specs.extend(extra_specs_part2());
    specs
}

fn extra_specs_part1() -> Vec<SnippetSpec<'static>> {
    vec![
        SnippetSpec::new(
            "l101_stack_log",
            "01-no-std-and-alloc.md",
            &["pub enum StackLogError", "pub struct StackLog<const N: usize>"],
        )
        .with_replacements(&[
            ("#![no_std]\n", ""),
            ("#![forbid(unsafe_code)]\n", ""),
            ("buf: [u8; N],", "pub(crate) buf: [u8; N],"),
            ("used: usize,", "pub(crate) used: usize,"),
        ]),
        SnippetSpec::new(
            "l101_append_safe_try_reserve",
            "01-no-std-and-alloc.md",
            &["pub fn append_safe(buf: &mut Vec<u8>"],
        )
        .with_replacements(&[("#![no_std]\n", "")]),
        SnippetSpec::new(
            "l101_frame_typestate_sealed",
            "01-no-std-and-alloc.md",
            &["pub mod frame {", "pub struct SecureFrame<'a, S: FrameState>"],
        )
        .with_replacements(&[(
            "pub struct SecureFrame<'a, S: FrameState>(&'a [u8], core::marker::PhantomData<fn() -> S>);",
            "pub struct SecureFrame<'a, S: FrameState>(pub(crate) &'a [u8], pub(crate) core::marker::PhantomData<fn() -> S>);",
        )]),
        SnippetSpec::new(
            "l102_hw_reg_update",
            "02-mmio-volatile-and-interrupts.md",
            &["pub struct HwReg<T>(core::cell::UnsafeCell<T>);", "pub fn update<"],
        )
        .with_replacements(&[(
            "pub struct HwReg<T>(core::cell::UnsafeCell<T>);",
            "pub struct HwReg<T>(pub(crate) core::cell::UnsafeCell<T>);",
        )]),
        SnippetSpec::new(
            "l102_spsc_push_from_isr",
            "02-mmio-volatile-and-interrupts.md",
            &["pub struct SpscRing<const N: usize>", "pub fn push_from_isr<"],
        )
        .with_replacements(&[("#![no_std]\n", "")]),
        SnippetSpec::new(
            "l102_spsc_pop_in_main",
            "02-mmio-volatile-and-interrupts.md",
            &["pub struct SpscRing<const N: usize>", "pub fn pop_in_main<"],
        )
        .with_replacements(&[
            ("buf: [AtomicU8; N],", "pub(crate) buf: [AtomicU8; N],"),
            ("head: AtomicUsize,", "pub(crate) head: AtomicUsize,"),
            ("tail: AtomicUsize,", "pub(crate) tail: AtomicUsize,"),
        ]),
        SnippetSpec::new(
            "l102_batch_ring_len",
            "02-mmio-volatile-and-interrupts.md",
            &["struct BatchRing<const N: usize>", "let ring = BatchRing { buf: b\"DEFC\""],
        )
        .with_run_fn_return("(ring.len(), ring.buf[0].load(Acquire))", "(usize, u8)"),
        SnippetSpec::new(
            "l102_batch_ring_drain_to",
            "02-mmio-volatile-and-interrupts.md",
            &["pub struct BatchRing<const N: usize>", "pub fn drain_to("],
        )
        .with_replacements(&[
            ("buf: [AtomicU8; N],", "pub(crate) buf: [AtomicU8; N],"),
            ("head: AtomicUsize,", "pub(crate) head: AtomicUsize,"),
            ("tail: AtomicUsize,", "pub(crate) tail: AtomicUsize,"),
        ]),
        SnippetSpec::new(
            "l102_mmio_word_sealed",
            "02-mmio-volatile-and-interrupts.md",
            &["pub trait MmioWord: Copy + sealed::Sealed {}"],
        )
        .with_first_match()
        .with_replacements(&[("#![no_std]\n", "")]),
    ]
}

fn extra_specs_part2() -> Vec<SnippetSpec<'static>> {
    vec![
        SnippetSpec::new(
            "l102b_ext_pressure_gauge",
            "02b-embedded-hal-drivers.md",
            &[
                "pub struct PressureGauge<S, P> {",
                "pub fn sample_and_flag(",
            ],
        )
        .with_first_match(),
        SnippetSpec::new(
            "l102b_ext_mock_spi_valve",
            "02b-embedded-hal-drivers.md",
            &[
                "use level_10_nostd::hal::{OutputPin, SpiDevice};",
                "pub struct MockValve",
            ],
        ),
        SnippetSpec::new(
            "l102b_ext_opens_valve_above_limit",
            "02b-embedded-hal-drivers.md",
            &["fn opens_valve_only_above_limit()"],
        )
        .with_replacements(&[
            (
                "#[test]\nfn opens_valve_only_above_limit()",
                "pub(crate) fn opens_valve_only_above_limit() -> bool",
            ),
            (
                "assert!(high_gauge.valve.is_open);",
                "assert!(high_gauge.valve.is_open);\n    high_gauge.valve.is_open",
            ),
        ]),
        SnippetSpec::new(
            "l102b_ext_isolates_spi_and_pin_faults",
            "02b-embedded-hal-drivers.md",
            &["fn isolates_spi_and_pin_faults()"],
        )
        .with_replacements(&[
            (
                "#[test]\nfn isolates_spi_and_pin_faults()",
                "pub(crate) fn isolates_spi_and_pin_faults() -> bool",
            ),
            (
                "assert_eq!(pin_fault.sample_and_flag(70), Err(GaugeError::Pin(2)));",
                "assert_eq!(pin_fault.sample_and_flag(70), Err(GaugeError::Pin(2)));\n    true",
            ),
        ]),
        SnippetSpec::new(
            "l102b_spi_operation_tx",
            "02b-embedded-hal-drivers.md",
            &["pub enum Operation<'a>", "pub fn read_sensor_reg<"],
        )
        .with_replacements(&[("#![no_std]\n", "")]),
        SnippetSpec::new(
            "l102b_spi_mock_tx_order",
            "02b-embedded-hal-drivers.md",
            &["struct Op(&'static str);", "struct MockSpiTx("],
        )
        .with_run_fn_return(
            "read_sensor_reg(&mut MockSpiTx(vec![]), 0x0F).0.len()",
            "usize",
        ),
        SnippetSpec::new(
            "l102b_i2c_trait_read_temp",
            "02b-embedded-hal-drivers.md",
            &["pub trait I2c {", "pub fn read_temp_raw<B: I2c>"],
        )
        .with_replacements(&[("#![no_std]\n", "")]),
        SnippetSpec::new(
            "l102b_delay_ns_trait",
            "02b-embedded-hal-drivers.md",
            &["pub trait DelayNs {", "fn delay_ms(&mut self, mut ms: u32)"],
        ),
        SnippetSpec::new(
            "l102b_strobe_latch",
            "02b-embedded-hal-drivers.md",
            &[
                "fn strobe_latch<P: OutputPin>",
                "struct MockPin(Vec<bool>);",
            ],
        )
        .with_run_fn_return("pin.0", "Vec<bool>"),
        SnippetSpec::new(
            "l103_sandbox_policy_pub",
            "03-syscalls-and-sandboxing.md",
            &["pub enum Syscall {", "pub struct SandboxPolicy {"],
        ),
        SnippetSpec::new(
            "l103_sandbox_policy_run",
            "03-syscalls-and-sandboxing.md",
            &[
                "enum Syscall {",
                "let policy = SandboxPolicy::WORKER_STRICT;",
            ],
        )
        .with_run_fn_return(
            "(policy.check(Syscall::Read).is_ok(), policy.check(Syscall::Execve).is_err())",
            "(bool, bool)",
        ),
    ]
}
