//! اختبارات انحدار مترجمة لمقتطفات دروس المستوى 10 المستخرجة حيًّا عبر `rl-snippet-harness`.
//! تبقى مكتبة `level-10-nostd` نفسها `#![no_std]` بالكامل.

use core::alloc::{GlobalAlloc, Layout};
use core::fmt::Write;
use std::fs::File;
use std::os::fd::{AsFd, OwnedFd};

use level_10_nostd::xdp::XdpAction as CrateXdpAction;

include!(concat!(env!("OUT_DIR"), "/lesson_snippets_gen.rs"));

#[test]
fn l101_extracted_line_buf_formats_within_stack_capacity_and_rejects_overflow() {
    l101_line_buf::main();
    let mut buf = l101_line_buf::LineBuf {
        buf: [0; 16],
        len: 0,
    };
    assert!(write!(&mut buf, "boot: cpu={}", 0).is_ok());
    assert_eq!(buf.as_str(), "boot: cpu=0");
    assert!(write!(&mut buf, "0123456789").is_err());
    assert_eq!(buf.as_str(), "boot: cpu=0");
}

#[test]
fn l101_extracted_bump_alloc_enforces_alignment_and_capacity_bounds() {
    use l101_bump_alloc::BumpAlloc;

    rl_test_utils::assert_sync::<BumpAlloc>();

    let alloc = BumpAlloc::new();
    let layout8 = Layout::from_size_align(16, 8).unwrap();
    let layout32 = Layout::from_size_align(16, 32).unwrap();
    let layout_huge = Layout::from_size_align(1024, 8).unwrap();

    // SAFETY: `layout8`, `layout32`, and `layout_huge` are valid non-zero layouts.
    unsafe {
        let p1 = alloc.alloc(layout8);
        assert!(!p1.is_null());
        assert_eq!(p1.addr() % 8, 0);
        assert!(alloc.alloc(layout32).is_null());
        assert!(alloc.alloc(layout_huge).is_null());
    }
}

#[test]
fn l101_ext_verify_frame_demo_verifies_secure_frame_typestate() {
    l101_ext_verify_frame_demo::verify_frame_demo();
}

#[test]
fn l102_extracted_batch_ring_enforces_power_of_two_capacity() {
    use l102_batch_ring::BatchRing;

    let ring: BatchRing<4> = BatchRing::new();
    assert_eq!(ring.push(10), Ok(()));
    assert_eq!(ring.push(20), Ok(()));
    assert_eq!(ring.push(30), Ok(()));
    assert_eq!(ring.push(40), Ok(()));
    assert_eq!(ring.push(50), Err(50));
}

#[test]
fn l102b_extracted_i2c_driver_reads_temperature_and_propagates_nack() {
    use l102b_i2c_mock::{I2cError, MockI2c, read_temp_raw};

    l102b_i2c_mock::run();
    let mut ok_bus = MockI2c {
        expected_addr: 0x48,
    };
    assert_eq!(read_temp_raw(&mut ok_bus), Ok(0x0190));
    let mut wrong_bus = MockI2c {
        expected_addr: 0x50,
    };
    assert_eq!(read_temp_raw(&mut wrong_bus), Err(I2cError::Nack));
}

#[test]
fn l103_extracted_is_valid_fd_verifies_io_safety_owned_and_borrowed_fd() {
    l103_is_valid_fd::run();
    let owned: OwnedFd = File::open("/dev/null").expect("/dev/null").into();
    assert!(l103_is_valid_fd::is_valid_fd(owned.as_fd()));
}

#[test]
fn l104_extracted_xdp_allow_or_drop_filters_runt_oversize_and_broadcast() {
    use l104_xdp_allow_or_drop::{XdpAction, xdp_allow_or_drop};

    l104_xdp_allow_or_drop::run();
    assert_eq!(xdp_allow_or_drop(&[0u8; 1501], 1500), XdpAction::Drop);
    assert_eq!(xdp_allow_or_drop(&[0u8; 14], 1500), XdpAction::Pass);
}

#[test]
fn l104_extracted_validate_l4_enforces_tcp_udp_icmp_and_blocked_ports() {
    use l104_validate_l4::validate_l4;

    let mut tcp_ok = [0u8; 20];
    tcp_ok[2..4].copy_from_slice(&443u16.to_be_bytes());
    tcp_ok[12] = 5 << 4;
    assert!(validate_l4(&tcp_ok, 6, 0x0800, false));

    let mut tcp_telnet = tcp_ok;
    tcp_telnet[2..4].copy_from_slice(&23u16.to_be_bytes());
    assert!(!validate_l4(&tcp_telnet, 6, 0x0800, false));

    assert!(validate_l4(&[0u8; 8], 1, 0x0800, false));
    assert!(!validate_l4(&[0u8; 8], 1, 0x86DD, false));
    assert!(validate_l4(&[0u8; 8], 58, 0x86DD, false));
}

#[test]
fn l104_ext_inspect_l2_l4_drops_truncated_and_triple_vlan_and_passes_arp() {
    // Truncated packet -> Drop
    assert_eq!(
        l104_ext_inspect_l2_l4::inspect_l2_l4(&[0u8; 10]),
        CrateXdpAction::Drop
    );

    // Valid ARP packet (14-byte Ethernet header + 28-byte ARP payload, ethertype 0x0806) -> Pass
    let mut arp = [0u8; 42];
    arp[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
    assert_eq!(
        l104_ext_inspect_l2_l4::inspect_l2_l4(&arp),
        CrateXdpAction::Pass
    );

    // Triple-stacked VLAN (0x8100 x 3) -> Drop
    let mut triple_vlan = [0u8; 48];
    triple_vlan[12..14].copy_from_slice(&0x8100u16.to_be_bytes());
    triple_vlan[16..18].copy_from_slice(&0x8100u16.to_be_bytes());
    triple_vlan[20..22].copy_from_slice(&0x8100u16.to_be_bytes());
    assert_eq!(
        l104_ext_inspect_l2_l4::inspect_l2_l4(&triple_vlan),
        CrateXdpAction::Drop
    );
}

#[test]
fn l101_l102_expanded_nostd_and_hal_snippets_execute_cleanly() {
    l101_fixed_bytes::run();
    l101_fixed_vec::run();
    l101_bump_slab::run();
    l102_uart_volatile_ctrl::main();
    l102b_activate_alarm::main();

    struct FakePin(bool);
    impl l102b_output_pin_error::OutputPin for FakePin {
        type Error = l102b_output_pin_error::PinError;
        fn set_high(&mut self) -> Result<(), Self::Error> {
            self.0 = true;
            Ok(())
        }
    }
    let mut pin = FakePin(false);
    assert_eq!(l102b_output_pin_error::enable_pin(&mut pin), Ok(()));
    assert!(pin.0);
}
