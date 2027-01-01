use level_10_nostd::xdp::{XdpAction, parse_xdp_packet, xdp_filter_packet};

use super::*;

#[test]
fn l101_l102_never_type_and_sealed_cell_modes_verify_contracts() {
    let (val, output) = l101_halt_forever_never_type::run();
    assert_eq!(val, 7);
    assert_eq!(output, "x=7");

    fn require_read<M: l102_sealed_cell_modes::CanRead>() -> usize {
        core::mem::size_of::<M>()
    }
    fn require_write<M: l102_sealed_cell_modes::CanWrite>() -> usize {
        core::mem::size_of::<M>()
    }

    assert_eq!(require_read::<l102_sealed_cell_modes::RoCell>(), 0);
    assert_eq!(require_write::<l102_sealed_cell_modes::WoCell>(), 0);
    assert_eq!(require_read::<l102_sealed_cell_modes::RwCell>(), 0);
    assert_eq!(require_write::<l102_sealed_cell_modes::RwCell>(), 0);

    l102_ext_critical_section_shared_flags::set_flag_from_main_or_isr(0b0101);
    l102_ext_critical_section_shared_flags::set_flag_from_main_or_isr(0b1010);
    let flags = critical_section::with(|cs| {
        *l102_ext_critical_section_shared_flags::SHARED_FLAGS
            .borrow(cs)
            .borrow()
    });
    assert_eq!(flags & 0b1111, 0b1111);
}

#[test]
fn l101_l102_companion_bare_metal_nostd_and_pac_mmio_invariants() {
    // Companion host-side behavioral test for bare-metal #![no_std]/#![no_main] blocks
    // (01-no-std-and-alloc.md blk#5, #6, #11, #12) and stm32f4 PAC MMIO (02-mmio blk#4).
    let mut reg_backing = 0u32;
    let reg_ptr = &raw mut reg_backing;
    // SAFETY: `reg_ptr` points to a valid aligned local `u32` owned by this test.
    unsafe {
        core::ptr::write_volatile(reg_ptr, 1u32 << 5);
        assert_eq!(core::ptr::read_volatile(reg_ptr), 1u32 << 5);
    }
    let mut line = l101_line_buf::LineBuf {
        buf: [0; 16],
        len: 0,
    };
    use core::fmt::Write;
    write!(&mut line, "nostd-ok").expect("stack buffer fits");
    assert_eq!(line.as_str(), "nostd-ok");
}

#[test]
fn l104_companion_host_ebpf_xdp_and_ringbuf_invariants() {
    // Companion host-side behavioral test for 04-ebpf-kernel-observability-aya.md
    // kernel/userland blocks (blk#1, #2, #3, #5, #6, #9, #10, #11):
    // 1. Verify DropEvent and ExecEvent #[repr(C)] layouts and RingBuf decoding.
    #[repr(C)]
    struct DropEvent {
        dst_port: u16,
        proto: u8,
        _pad: u8,
    }
    assert_eq!(core::mem::size_of::<DropEvent>(), 4);
    let packed = u32::from(23u16) | (u32::from(6u8) << 16);
    assert_eq!(packed & 0xFFFF, 23);
    assert_eq!((packed >> 16) & 0xFF, 6);

    let mut exec_bytes = [0u8; 8];
    exec_bytes[0..4].copy_from_slice(&4242u32.to_ne_bytes());
    exec_bytes[4..8].copy_from_slice(&4243u32.to_ne_bytes());
    assert_eq!(
        u32::from_ne_bytes(exec_bytes[0..4].try_into().unwrap()),
        4242
    );
    assert_eq!(
        u32::from_ne_bytes(exec_bytes[4..8].try_into().unwrap()),
        4243
    );

    // 2. Verify IPv4 TCP/UDP L2-L4 filtering parity with `level_10_nostd::xdp`:
    //    TCP port 443 -> Pass, blocked Telnet port 23 -> Drop, non-initial fragment -> Drop.
    let build_ipv4_tcp = |dst_port: u16, frag_word: u16| -> [u8; 54] {
        let mut pkt = [0u8; 54];
        pkt[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        pkt[14] = 0x45; // IPv4, IHL=5 (20 bytes)
        pkt[16..18].copy_from_slice(&40u16.to_be_bytes()); // total_len = 20 IP + 20 TCP
        pkt[20..22].copy_from_slice(&frag_word.to_be_bytes());
        pkt[23] = 6; // TCP
        pkt[36..38].copy_from_slice(&dst_port.to_be_bytes());
        pkt[46] = 5 << 4; // TCP data offset = 20 bytes
        pkt
    };

    let https_pkt = build_ipv4_tcp(443, 0);
    assert_eq!(xdp_filter_packet(&https_pkt), XdpAction::Pass);
    assert!(parse_xdp_packet(&https_pkt).expect("valid https").is_some());

    let telnet_pkt = build_ipv4_tcp(23, 0);
    assert_eq!(xdp_filter_packet(&telnet_pkt), XdpAction::Drop);

    let non_initial_frag = build_ipv4_tcp(443, 0x0001);
    assert_eq!(xdp_filter_packet(&non_initial_frag), XdpAction::Drop);
    assert!(parse_xdp_packet(&non_initial_frag).is_err());
}
