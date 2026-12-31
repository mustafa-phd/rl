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
    let mut reg = l102_hw_reg_update::HwReg(UnsafeCell::new(0b0001u32));
    reg.update(|v| v | 0b0100);
    assert_eq!(reg.load(), 0b0101);

    // SpscRing push_from_isr & pop_in_main
    let spsc = l102_spsc_push_from_isr::SpscRing::<2>::new();
    assert_eq!(l102_spsc_push_from_isr::push_from_isr(&spsc, 10), Ok(()));
    assert_eq!(l102_spsc_push_from_isr::push_from_isr(&spsc, 20), Ok(()));
    assert_eq!(l102_spsc_push_from_isr::push_from_isr(&spsc, 30), Err(30));

    let pop_ring = l102_spsc_pop_in_main::SpscRing {
        buf: [AtomicU8::new(7), AtomicU8::new(9)],
        head: AtomicUsize::new(0),
        tail: AtomicUsize::new(2),
    };
    assert_eq!(l102_spsc_pop_in_main::pop_in_main(&pop_ring), Some(7));
    assert_eq!(l102_spsc_pop_in_main::pop_in_main(&pop_ring), Some(9));
    assert_eq!(l102_spsc_pop_in_main::pop_in_main(&pop_ring), None);

    // BatchRing len & drain_to
    assert_eq!(l102_batch_ring_len::run(), (4, b'D'));
    let drain_ring = l102_batch_ring_drain_to::BatchRing {
        buf: b"ABCD".map(AtomicU8::new),
        head: AtomicUsize::new(1),
        tail: AtomicUsize::new(4),
    };
    let mut out = [0u8; 4];
    assert_eq!(drain_ring.drain_to(&mut out), 3);
    assert_eq!(&out[..3], b"BCD");

    // MmioWord sealed trait
    fn check_mmio_word<T: l102_mmio_word_sealed::MmioWord>() -> usize {
        core::mem::size_of::<T>()
    }
    assert_eq!(check_mmio_word::<u32>(), 4);
}

#[test]
fn l10_embedded_hal_and_sandbox_extra_snippets() {
    // External level-10-nostd HAL blocks
    let mut gauge = l102b_ext_pressure_gauge::PressureGauge {
        spi: l102b_ext_mock_spi_valve::MockSpi { reading: Ok(85) },
        valve: l102b_ext_mock_spi_valve::MockValve { is_open: false },
    };
    assert_eq!(gauge.sample_and_flag(70), Ok(85));
    assert!(gauge.valve.is_open);

    assert!(l102b_ext_opens_valve_above_limit::opens_valve_only_above_limit());
    assert!(l102b_ext_isolates_spi_and_pin_faults::isolates_spi_and_pin_faults());

    // SpiDeviceTx Operation
    struct FakeSpiTx;
    impl l102b_spi_operation_tx::SpiDeviceTx for FakeSpiTx {
        type Error = ();
        fn transaction(
            &mut self,
            ops: &mut [l102b_spi_operation_tx::Operation<'_>],
        ) -> Result<(), ()> {
            for op in ops {
                if let l102b_spi_operation_tx::Operation::Read(rx) = op {
                    rx.copy_from_slice(&[0x12, 0x34]);
                }
            }
            Ok(())
        }
    }
    assert_eq!(
        l102b_spi_operation_tx::read_sensor_reg(&mut FakeSpiTx, 0x0F),
        Ok([0x12, 0x34])
    );
    assert_eq!(l102b_spi_mock_tx_order::run(), 5);

    // I2c trait
    struct FakeI2c;
    impl l102b_i2c_trait_read_temp::I2c for FakeI2c {
        type Error = u8;
        fn write_read(&mut self, addr: u8, _write: &[u8], read: &mut [u8]) -> Result<(), u8> {
            if addr == 0x48 {
                read.copy_from_slice(&[0x01, 0x90]);
                Ok(())
            } else {
                Err(1)
            }
        }
    }
    assert_eq!(
        l102b_i2c_trait_read_temp::read_temp_raw(&mut FakeI2c),
        Ok(0x0190)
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
    assert_eq!(l102b_strobe_latch::run(), vec![true, false, true]);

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
    assert_eq!(l103_sandbox_policy_run::run(), (true, true));
}
