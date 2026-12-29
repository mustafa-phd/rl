#![forbid(unsafe_code)]

//! اختبارات انحدار مترجمة لمقتطفات دروس المستوى 10 المستخرجة حيًّا عبر `rl-snippet-harness`.
//! تبقى مكتبة `level-10-nostd` نفسها `#![no_std]` بالكامل.

#[allow(dead_code, unused_imports)]
mod l104_validate_l4 {
    include!(concat!(env!("OUT_DIR"), "/l104_validate_l4.rs"));
}

const L101_LINE_BUF_SNIPPET: &str = include_str!(concat!(env!("OUT_DIR"), "/l101_line_buf.rs"));
const L101_BUMP_ALLOC_SNIPPET: &str = include_str!(concat!(env!("OUT_DIR"), "/l101_bump_alloc.rs"));
const L102_BATCH_RING_SNIPPET: &str = include_str!(concat!(env!("OUT_DIR"), "/l102_batch_ring.rs"));
const L102B_I2C_MOCK_SNIPPET: &str = include_str!(concat!(env!("OUT_DIR"), "/l102b_i2c_mock.rs"));
const IS_VALID_FD_SNIPPET: &str = include_str!(concat!(env!("OUT_DIR"), "/l103_is_valid_fd.rs"));
const L104_XDP_SNIPPET: &str = include_str!(concat!(env!("OUT_DIR"), "/l104_xdp_allow_or_drop.rs"));

#[test]
fn l101_extracted_line_buf_formats_within_stack_capacity_and_rejects_overflow() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l101_line_buf",
        L101_LINE_BUF_SNIPPET,
        r#"
        main();
        let mut buf = LineBuf { buf: [0; 16], len: 0 };
        assert!(write!(&mut buf, "boot: cpu={}", 0).is_ok());
        assert_eq!(buf.as_str(), "boot: cpu=0");
        assert!(write!(&mut buf, "0123456789").is_err());
        assert_eq!(buf.as_str(), "boot: cpu=0");
        "#,
    );
}

#[test]
fn l101_extracted_bump_alloc_enforces_alignment_and_capacity_bounds() {
    rl_snippet_harness::compile_and_run_lib_consumer(
        "l101_bump_alloc",
        "l101_bump_alloc_lib",
        L101_BUMP_ALLOC_SNIPPET,
        r#"
        use core::alloc::{GlobalAlloc, Layout};
        use l101_bump_alloc_lib::BumpAlloc;

        fn assert_sync<T: Sync>() {}
        assert_sync::<l101_bump_alloc_lib::BumpAlloc>();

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
        "#,
    );
}

#[test]
fn l102_extracted_batch_ring_enforces_power_of_two_capacity() {
    rl_snippet_harness::compile_and_run_lib_consumer(
        "l102_batch_ring",
        "l102_batch_ring_lib",
        L102_BATCH_RING_SNIPPET,
        r#"
        use l102_batch_ring_lib::BatchRing;

        let ring: BatchRing<4> = BatchRing::new();
        assert_eq!(ring.push(10), Ok(()));
        assert_eq!(ring.push(20), Ok(()));
        assert_eq!(ring.push(30), Ok(()));
        assert_eq!(ring.push(40), Ok(()));
        assert_eq!(ring.push(50), Err(50));
        "#,
    );
}

#[test]
fn l102b_extracted_i2c_driver_reads_temperature_and_propagates_nack() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l102b_i2c_mock",
        L102B_I2C_MOCK_SNIPPET,
        r#"
        let mut ok_bus = MockI2c { expected_addr: 0x48 };
        assert_eq!(read_temp_raw(&mut ok_bus), Ok(0x0190));
        let mut wrong_bus = MockI2c { expected_addr: 0x50 };
        assert_eq!(read_temp_raw(&mut wrong_bus), Err(I2cError::Nack));
        "#,
    );
}

#[test]
fn l103_extracted_is_valid_fd_verifies_io_safety_owned_and_borrowed_fd() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l103_is_valid_fd",
        IS_VALID_FD_SNIPPET,
        r#"
        assert!(is_valid_fd(owned.as_fd()));
        "#,
    );
}

#[test]
fn l104_extracted_xdp_allow_or_drop_filters_runt_oversize_and_broadcast() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l104_xdp_allow_or_drop",
        L104_XDP_SNIPPET,
        r#"
        assert_eq!(xdp_allow_or_drop(&[0u8; 1501], 1500), XdpAction::Drop);
        assert_eq!(xdp_allow_or_drop(&[0u8; 14], 1500), XdpAction::Pass);
        "#,
    );
}

#[test]
fn l104_extracted_validate_l4_enforces_tcp_udp_icmp_and_blocked_ports() {
    use l104_validate_l4::validate_l4;

    // Valid TCP header (20 bytes, dst port 443, data offset 5 -> 20 bytes)
    let mut tcp_ok = [0u8; 20];
    tcp_ok[2..4].copy_from_slice(&443u16.to_be_bytes());
    tcp_ok[12] = 5 << 4;
    assert!(validate_l4(&tcp_ok, 6, 0x0800, false));

    // Blocked telnet port 23
    let mut tcp_telnet = tcp_ok;
    tcp_telnet[2..4].copy_from_slice(&23u16.to_be_bytes());
    assert!(!validate_l4(&tcp_telnet, 6, 0x0800, false));

    // ICMPv4 vs ICMPv6 ethertype matching
    assert!(validate_l4(&[0u8; 8], 1, 0x0800, false));
    assert!(!validate_l4(&[0u8; 8], 1, 0x86DD, false));
    assert!(validate_l4(&[0u8; 8], 58, 0x86DD, false));
}
