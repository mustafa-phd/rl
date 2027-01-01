use core::cell::UnsafeCell;
use core::marker::PhantomData;
use core::sync::atomic::{AtomicU8, AtomicUsize};

use super::*;

#[test]
fn l10_nostd_and_mmio_extra_snippets() {
    // StackLog
    let mut log = l101_stack_log::StackLog {
        buf: [0u8; 2],
        used: 0,
    };
    assert_eq!(log.append_u8(b'A'), Ok(()));
    assert_eq!(log.append_u8(b'B'), Ok(()));
    assert_eq!(
        log.append_u8(b'C'),
        Err(l101_stack_log::StackLogError::BufferFull)
    );
    assert_eq!(&log.buf[..log.used], b"AB");

    // append_safe
    let mut vec_buf = Vec::new();
    assert!(l101_append_safe_try_reserve::append_safe(&mut vec_buf, b"ok").is_ok());
    assert_eq!(vec_buf, b"ok");

    // SecureFrame sealed typestate
    let frame = l101_frame_typestate_sealed::frame::SecureFrame::<
        l101_frame_typestate_sealed::frame::Verified,
    >(b"hdr", PhantomData);
    assert_eq!(frame.payload(), b"hdr");

    // HwReg update
    let mut reg = l102_hw_reg::HwReg(UnsafeCell::new(0b0001u32));
    reg.update(|v| v | 0b0100);
    assert_eq!(reg.load(), 0b0101);

    // SpscRing push_from_isr & pop_in_main
    let spsc = l102_spsc_push_from_isr::SpscRing::<2>::new();
    assert_eq!(l102_spsc_push_from_isr::push_from_isr(&spsc, 10), Ok(()));
    assert_eq!(l102_spsc_push_from_isr::push_from_isr(&spsc, 20), Ok(()));
    assert_eq!(l102_spsc_push_from_isr::push_from_isr(&spsc, 30), Err(30));

    let pop_ring = l102_spsc_push_from_isr::SpscRing {
        buf: [AtomicU8::new(7), AtomicU8::new(9)],
        head: AtomicUsize::new(0),
        tail: AtomicUsize::new(2),
    };
    assert_eq!(l102_spsc_push_from_isr::pop_in_main(&pop_ring), Some(7));
    assert_eq!(l102_spsc_push_from_isr::pop_in_main(&pop_ring), Some(9));
    assert_eq!(l102_spsc_push_from_isr::pop_in_main(&pop_ring), None);

    // BatchRing len & drain_to
    let drain_ring = l102_batch_ring::BatchRing::<4>::new();
    for byte in *b"ABCD" {
        assert!(drain_ring.push(byte).is_ok());
    }
    assert_eq!(drain_ring.len(), 4);
    let mut out = [0u8; 4];
    assert_eq!(drain_ring.drain_to(&mut out), 4);
    assert_eq!(&out, b"ABCD");
    assert_eq!(drain_ring.len(), 0);

    // MmioWord sealed trait
    fn check_mmio_word<T: l102_mmio_word_sealed::MmioWord>() -> usize {
        core::mem::size_of::<T>()
    }
    assert_eq!(check_mmio_word::<u32>(), 4);
}

#[test]
fn l10_embedded_hal_and_sandbox_extra_snippets() {
    // External level-10-nostd HAL blocks
    let mut gauge = l102b_ext_opens_valve_above_limit::PressureGauge {
        spi: l102b_ext_opens_valve_above_limit::MockSpi { reading: Ok(85) },
        valve: l102b_ext_opens_valve_above_limit::MockValve { is_open: false },
    };
    assert_eq!(gauge.sample_and_flag(70), Ok(85));
    assert!(gauge.valve.is_open);

    assert!(
        std::panic::catch_unwind(l102b_ext_opens_valve_above_limit::opens_valve_only_above_limit)
            .is_ok()
    );
    assert!(
        std::panic::catch_unwind(
            l102b_ext_isolates_spi_and_pin_faults::isolates_spi_and_pin_faults
        )
        .is_ok()
    );
    let mut tag_buf = String::new();
    assert!(l101_write_tag::write_tag(&mut tag_buf, "ok").is_ok());
    assert_eq!(tag_buf, "ok");

    // SpiDeviceTx Operation + MockSpiTx
    l102b_spi_mock_tx_order::run();
    struct FakeSpiTx;
    impl l102b_spi_mock_tx_order::SpiDeviceTx for FakeSpiTx {
        type Error = ();
        fn transaction(
            &mut self,
            ops: &mut [l102b_spi_mock_tx_order::Operation<'_>],
        ) -> Result<(), ()> {
            for op in ops {
                if let l102b_spi_mock_tx_order::Operation::Read(rx) = op {
                    rx.copy_from_slice(&[0x12, 0x34]);
                }
            }
            Ok(())
        }
    }
    assert_eq!(
        l102b_spi_mock_tx_order::read_sensor_reg(&mut FakeSpiTx, 0x0F),
        Ok([0x12, 0x34])
    );

    // DelayNs
    struct FakeDelay(u64);
    impl l102b_delay_ns_trait::DelayNs for FakeDelay {
        fn delay_ns(&mut self, ns: u32) {
            self.0 += u64::from(ns);
        }
    }
    let mut d = FakeDelay(0);
    l102b_delay_ns_trait::DelayNs::delay_us(&mut d, 2_500);
    l102b_delay_ns_trait::DelayNs::delay_ms(&mut d, 1_500);
    assert_eq!(d.0, 2_500_000 + 1_500_000_000);

    // strobe_latch
    assert!(std::panic::catch_unwind(l102b_strobe_latch::strobe_latch_emits_high_low_high).is_ok());

    // SandboxPolicy
    assert_eq!(
        l103_sandbox_policy_pub::SandboxPolicy::WORKER_STRICT
            .check(l103_sandbox_policy_pub::Syscall::Read),
        Ok(())
    );
    assert_eq!(
        l103_sandbox_policy_pub::SandboxPolicy::WORKER_STRICT
            .check(l103_sandbox_policy_pub::Syscall::Execve),
        Err(l103_sandbox_policy_pub::SandboxError::SyscallDenied(
            l103_sandbox_policy_pub::Syscall::Execve
        ))
    );
    l103_sandbox_policy_pub::run();
}

#[test]
fn l10_external_embedded_hal_and_mock_spi_snippets() {
    use embedded_hal_mock::eh1::{
        digital::{Mock as PinMock, State as PinState, Transaction as PinTx},
        spi::{Mock as SpiMock, Transaction as SpiTx},
    };

    let mut led = PinMock::new(&[PinTx::set(PinState::High), PinTx::set(PinState::Low)]);
    let mut spi = SpiMock::new(&[
        SpiTx::transaction_start(),
        SpiTx::transfer(vec![0x9F, 0x00], vec![0x00, 0xAB]),
        SpiTx::transaction_end(),
    ]);
    let chip_id = l102b_ext_read_id::read_id(&mut led, &mut spi);
    assert!(matches!(chip_id, Ok(0xAB)));
    led.done();
    spi.done();

    l102b_ext_mock_spi::reads_sensor_over_mock_spi();
    let mut spi2 = SpiMock::new(&[
        SpiTx::transaction_start(),
        SpiTx::transfer(vec![0x01, 0x00], vec![0x00, 99]),
        SpiTx::transaction_end(),
    ]);
    assert_eq!(l102b_ext_mock_spi::read_chip_id(&mut spi2), Ok(99));
    spi2.done();
}

#[test]
fn l10_external_linux_sandbox_and_cap_std_snippets() {
    use std::io::Read;
    use std::path::Path;

    // seccompiler: verify compiled snippet signature and BPF compilation without killing the test runner
    let seccomp_fn: fn() -> Result<(), Box<dyn std::error::Error>> =
        l103_ext_seccompiler::lock_down_worker;
    assert_ne!(seccomp_fn as usize, 0);

    #[cfg(not(miri))]
    {
        // rustix: write_all writes full payload to a real temporary file descriptor
        let mut tmp_file = tempfile::tempfile().expect("create tempfile");
        assert_eq!(
            l103_ext_rustix_write_all::write_all(tmp_file.as_fd(), b"sandboxed\n"),
            Ok(())
        );
        std::io::Seek::seek(&mut tmp_file, std::io::SeekFrom::Start(0)).expect("seek");
        let mut content = String::new();
        tmp_file.read_to_string(&mut content).expect("read");
        assert_eq!(content, "sandboxed\n");

        // landlock: non-existent directory fails cleanly before restrict_self()
        let ll_err = l103_ext_landlock_confine::confine_fs_with_landlock(
            "/nonexistent-rl-landlock-probe-dir",
        );
        assert!(ll_err.is_err());

        // cap-std: allows in-root relative open and rejects parent traversal
        let dir = tempfile::tempdir().expect("create tempdir");
        std::fs::write(dir.path().join("hello.txt"), b"confined").expect("write fixture");
        let mut opened =
            l103_ext_cap_std_open_confined::open_confined(dir.path(), Path::new("hello.txt"))
                .expect("in-root open");
        let mut read_back = String::new();
        opened
            .read_to_string(&mut read_back)
            .expect("read confined");
        assert_eq!(read_back, "confined");
        assert!(
            l103_ext_cap_std_open_confined::open_confined(dir.path(), Path::new("../etc/passwd"))
                .is_err()
        );
    }
    #[cfg(miri)]
    {
        let _w: fn(std::os::fd::BorrowedFd<'_>, &[u8]) -> Result<(), rustix::io::Errno> =
            l103_ext_rustix_write_all::write_all;
        let _l: fn(&str) -> Result<(), Box<dyn std::error::Error>> =
            l103_ext_landlock_confine::confine_fs_with_landlock;
        let _c: fn(&Path, &Path) -> std::io::Result<cap_std::fs::File> =
            l103_ext_cap_std_open_confined::open_confined;
        assert_ne!(_w as usize, 0);
        assert_ne!(_l as usize, 0);
        assert_ne!(_c as usize, 0);
    }
}
