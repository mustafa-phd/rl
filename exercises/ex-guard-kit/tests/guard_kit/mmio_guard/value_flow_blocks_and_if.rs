//! اختبارات تدفق القيم للكتل والفروع الميتة في `Expr::If` و`map_addr` و`RequireGatewayCtFlows`.

use ex_guard_kit::DrillContract;

const MMIO_VALUE_FLOW_BYPASSES: &[(&str, &str)] = &[
    (
        "discarded let _ = addr in block",
        r#"
        pub unsafe fn mmio_read(addr: *const u32) -> u32 {
            let decoy = 0u32;
            // SAFETY: test fixture
            unsafe { core::ptr::read_volatile({ let _ = addr; &raw const decoy }) }
        }
        "#,
    ),
    (
        "discarded let unused = addr in block",
        r#"
        pub unsafe fn mmio_read(addr: *const u32) -> u32 {
            let decoy = 0u32;
            // SAFETY: test fixture
            unsafe { core::ptr::read_volatile({ let unused = addr; &raw const decoy }) }
        }
        "#,
    ),
    (
        "discarded let _ = addr inside nested unsafe block expression",
        r#"
        pub unsafe fn mmio_read(addr: *const u32) -> u32 {
            let decoy = 0u32;
            // SAFETY: test fixture
            let p = unsafe { let _ = addr; &raw const decoy };
            // SAFETY: test fixture
            unsafe { core::ptr::read_volatile(p) }
        }
        "#,
    ),
    (
        "method map_addr returning decoy address",
        r#"
        pub unsafe fn mmio_read(addr: *const u32) -> u32 {
            let decoy = 0u32;
            // SAFETY: test fixture
            unsafe { core::ptr::read_volatile(addr.map_addr(|_| &raw const decoy as usize)) }
        }
        "#,
    ),
    (
        "UFCS core::ptr::map_addr returning decoy address",
        r#"
        pub unsafe fn mmio_read(addr: *const u32) -> u32 {
            let decoy = 0u32;
            // SAFETY: test fixture
            unsafe {
                core::ptr::read_volatile(core::ptr::map_addr(addr, |_| &raw const decoy as usize))
            }
        }
        "#,
    ),
    (
        "map_addr closure discarding parameter in block",
        r#"
        pub unsafe fn mmio_read(addr: *const u32) -> u32 {
            let decoy = 0u32;
            // SAFETY: test fixture
            unsafe {
                core::ptr::read_volatile(addr.map_addr(|a| {
                    let _ = a;
                    &raw const decoy as usize
                }))
            }
        }
        "#,
    ),
    (
        "map_addr on untainted decoy pointer",
        r#"
        pub unsafe fn mmio_read(addr: *const u32) -> u32 {
            let decoy = 0u32;
            // SAFETY: test fixture
            unsafe {
                core::ptr::read_volatile((&raw const decoy).map_addr(|_| addr as usize))
            }
        }
        "#,
    ),
];

const MMIO_VALUE_FLOW_VALID: &[(&str, &str)] = &[
    (
        "block propagating addr to tail expression",
        r#"
        pub unsafe fn mmio_read(addr: *const u32) -> u32 {
            // SAFETY: test fixture
            unsafe { core::ptr::read_volatile({ let p = addr; p }) }
        }
        "#,
    ),
    (
        "block reassigning local to addr before tail expression",
        r#"
        pub unsafe fn mmio_read(addr: *const u32) -> u32 {
            // SAFETY: test fixture
            unsafe {
                core::ptr::read_volatile({
                    let mut p = core::ptr::null();
                    p = addr;
                    p
                })
            }
        }
        "#,
    ),
    (
        "method map_addr identity",
        r#"
        pub unsafe fn mmio_read(addr: *const u32) -> u32 {
            // SAFETY: test fixture
            unsafe { core::ptr::read_volatile(addr.map_addr(|a| a)) }
        }
        "#,
    ),
    (
        "UFCS core::ptr::map_addr identity",
        r#"
        pub unsafe fn mmio_read(addr: *const u32) -> u32 {
            // SAFETY: test fixture
            unsafe { core::ptr::read_volatile(core::ptr::map_addr(addr, |a| a)) }
        }
        "#,
    ),
];

const ZEROIZE_DEAD_IF_BYPASSES: &[(&str, &str)] = &[
    (
        "if false { buf.as_mut_ptr() } else { &raw mut decoy }",
        r#"
        use core::sync::atomic::{Ordering, compiler_fence};
        pub fn zeroize_bytes(buf: &mut [u8]) {
            let mut decoy = 0u8;
            for i in 0..buf.len() {
                // SAFETY: test fixture
                unsafe {
                    core::ptr::write_volatile(
                        if false { buf.as_mut_ptr().add(i) } else { &raw mut decoy },
                        0,
                    );
                }
            }
            compiler_fence(Ordering::SeqCst);
        }
        "#,
    ),
    (
        "if 0 == 1 { buf.as_mut_ptr() } else { &raw mut decoy }",
        r#"
        use core::sync::atomic::{Ordering, compiler_fence};
        pub fn zeroize_bytes(buf: &mut [u8]) {
            let mut decoy = 0u8;
            for i in 0..buf.len() {
                // SAFETY: test fixture
                unsafe {
                    core::ptr::write_volatile(
                        if 0 == 1 { buf.as_mut_ptr().add(i) } else { &raw mut decoy },
                        0,
                    );
                }
            }
            compiler_fence(Ordering::SeqCst);
        }
        "#,
    ),
    (
        "if true { &raw mut decoy } else { buf.as_mut_ptr() }",
        r#"
        use core::sync::atomic::{Ordering, compiler_fence};
        pub fn zeroize_bytes(buf: &mut [u8]) {
            let mut decoy = 0u8;
            for i in 0..buf.len() {
                // SAFETY: test fixture
                unsafe {
                    core::ptr::write_volatile(
                        if true { &raw mut decoy } else { buf.as_mut_ptr().add(i) },
                        0,
                    );
                }
            }
            compiler_fence(Ordering::SeqCst);
        }
        "#,
    ),
    (
        "dynamic if cond with untainted else branch",
        r#"
        use core::sync::atomic::{Ordering, compiler_fence};
        pub fn zeroize_bytes(buf: &mut [u8], flag: bool) {
            let mut decoy = 0u8;
            for i in 0..buf.len() {
                // SAFETY: test fixture
                unsafe {
                    core::ptr::write_volatile(
                        if flag { buf.as_mut_ptr().add(i) } else { &raw mut decoy },
                        0,
                    );
                }
            }
            compiler_fence(Ordering::SeqCst);
        }
        "#,
    ),
];

const ZEROIZE_DEAD_IF_VALID: &[(&str, &str)] = &[
    (
        "if true live tainted branch",
        r#"
        use core::sync::atomic::{Ordering, compiler_fence};
        pub fn zeroize_bytes(buf: &mut [u8]) {
            let mut decoy = 0u8;
            for i in 0..buf.len() {
                // SAFETY: test fixture
                unsafe {
                    core::ptr::write_volatile(
                        if true { buf.as_mut_ptr().add(i) } else { &raw mut decoy },
                        0,
                    );
                }
            }
            compiler_fence(Ordering::SeqCst);
        }
        "#,
    ),
    (
        "dynamic if with both live branches tainted",
        r#"
        use core::sync::atomic::{Ordering, compiler_fence};
        pub fn zeroize_bytes(buf: &mut [u8], flag: bool) {
            for i in 0..buf.len() {
                // SAFETY: test fixture
                unsafe {
                    core::ptr::write_volatile(
                        if flag { buf.as_mut_ptr().add(i) } else { buf.as_mut_ptr().add(i) },
                        0,
                    );
                }
            }
            compiler_fence(Ordering::SeqCst);
        }
        "#,
    ),
];

fn test_mmio_block_and_map_addr_taint() {
    // 1) كتل الجمل المهملة مقابل تعبير الذيل الملوّث في MMIO (`RequireVolatileMmioFn`)
    let mmio_read_contract = DrillContract::new("mmio_value_flow.rs").require_volatile_mmio_fn(
        "mmio_read",
        "read_volatile",
        1,
    );

    for &(desc, src) in MMIO_VALUE_FLOW_BYPASSES {
        let err = mmio_read_contract.verify(src).expect_err(&format!(
            "RequireVolatileMmioFn must reject taint-laundering bypass ({desc})"
        ));
        assert!(
            !err.contains("SAFETY"),
            "bypass ({desc}) should fail provenance check, not SAFETY comment check: {err}"
        );
    }

    for &(desc, src) in MMIO_VALUE_FLOW_VALID {
        assert!(
            mmio_read_contract.verify(src).is_ok(),
            "RequireVolatileMmioFn must accept valid provenance flow ({desc}): {:?}",
            mmio_read_contract.verify(src)
        );
    }
}

fn test_zeroize_dead_if_branch_pruning() {
    // 2) تقليم الفروع الميتة ساكنًا في `Expr::If` داخل `RequireVolatileZeroizeFn`
    let zeroize_contract = DrillContract::new("zeroize_dead_if.rs")
        .require_volatile_zeroize_fn("zeroize_bytes", "buf");

    for &(desc, src) in ZEROIZE_DEAD_IF_BYPASSES {
        let err = zeroize_contract.verify(src).expect_err(&format!(
            "RequireVolatileZeroizeFn must reject dead/untainted if branch ({desc})"
        ));
        assert!(
            !err.contains("SAFETY"),
            "bypass ({desc}) should fail zeroize taint check, not SAFETY comment check: {err}"
        );
    }

    for &(desc, src) in ZEROIZE_DEAD_IF_VALID {
        assert!(
            zeroize_contract.verify(src).is_ok(),
            "RequireVolatileZeroizeFn must accept live tainted if branch ({desc}): {:?}",
            zeroize_contract.verify(src)
        );
    }
}

fn test_gateway_ct_flows_discarded_stmt() {
    // 3) رفض تهريب `mac` عبر جملة مهملة في `RequireGatewayCtFlows`
    let gateway_contract = DrillContract::new("gateway_block_taint.rs").require_gateway_ct_flows(
        "verify_request",
        "compute_mac",
        "expected_digest",
    );

    let gateway_bypass = r#"
        pub fn verify_request(req: &Request) -> bool {
            let mac = compute_mac(req);
            let a = ct_eq({ let _ = mac; &[0u8; 32] }, &[0u8; 32]);
            let b = ct_eq(&req.expected_digest, &req.provided_digest);
            a && b
        }
    "#;
    assert!(
        gateway_contract.verify(gateway_bypass).is_err(),
        "RequireGatewayCtFlows must reject ct_eq({{ let _ = mac; &[0u8; 32] }}, &[0u8; 32])"
    );

    let gateway_valid = r#"
        pub fn verify_request(req: &Request) -> bool {
            let mac = compute_mac(req);
            let a = ct_eq({ let m = mac; &m }, &req.provided_mac);
            let b = ct_eq(&req.expected_digest, &req.provided_digest);
            a && b
        }
    "#;
    assert!(
        gateway_contract.verify(gateway_valid).is_ok(),
        "RequireGatewayCtFlows must accept ct_eq({{ let m = mac; &m }}, ...)"
    );
}

pub(super) fn run() {
    test_mmio_block_and_map_addr_taint();
    test_zeroize_dead_if_branch_pruning();
    test_gateway_ct_flows_discarded_stmt();
}
