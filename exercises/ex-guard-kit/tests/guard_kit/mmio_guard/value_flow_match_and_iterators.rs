//! اختبارات تدفق القيم لـ `match`/`loop`/الصفوف والمكررات الكسولة وتظليل الدوال المساعدة المحلية.

use ex_guard_kit::{DrillContract, ParsedSource};

const VALUE_FLOW_BYPASSES: &[(&str, &str)] = &[
    (
        "match scrutinee unbound wildcard returning decoy",
        r#"
        pub unsafe fn mmio_read(addr: *const u32) -> u32 {
            let decoy = 0u32;
            // SAFETY: test fixture
            unsafe { core::ptr::read_volatile(match addr { _ => &raw const decoy }) }
        }
        "#,
    ),
    (
        "match dead literal arm returning addr, live wildcard returning decoy",
        r#"
        pub unsafe fn mmio_read(addr: *const u32) -> u32 {
            let decoy = 0u32;
            // SAFETY: test fixture
            unsafe { core::ptr::read_volatile(match 0 { 1 => addr, _ => &raw const decoy }) }
        }
        "#,
    ),
    (
        "match if false guard arm returning addr, live wildcard returning decoy",
        r#"
        pub unsafe fn mmio_read(addr: *const u32) -> u32 {
            let decoy = 0u32;
            // SAFETY: test fixture
            unsafe { core::ptr::read_volatile(match addr { p if false => p, _ => &raw const decoy }) }
        }
        "#,
    ),
    (
        "loop discarding addr and breaking with decoy",
        r#"
        pub unsafe fn mmio_read(addr: *const u32) -> u32 {
            let decoy = 0u32;
            // SAFETY: test fixture
            unsafe { core::ptr::read_volatile(loop { let _ = addr; break &raw const decoy; }) }
        }
        "#,
    ),
    (
        "tuple .1 projection selecting decoy instead of addr",
        r#"
        pub unsafe fn mmio_read(addr: *const u32) -> u32 {
            let decoy = 0u32;
            // SAFETY: test fixture
            unsafe { core::ptr::read_volatile((addr, &raw const decoy).1) }
        }
        "#,
    ),
];

const VALUE_FLOW_VALID: &[(&str, &str)] = &[
    (
        "match binding scrutinee pattern p => p",
        r#"
        pub unsafe fn mmio_read(addr: *const u32) -> u32 {
            // SAFETY: test fixture
            unsafe { core::ptr::read_volatile(match addr { p => p }) }
        }
        "#,
    ),
    (
        "loop breaking with addr",
        r#"
        pub unsafe fn mmio_read(addr: *const u32) -> u32 {
            // SAFETY: test fixture
            unsafe { core::ptr::read_volatile(loop { break addr; }) }
        }
        "#,
    ),
    (
        "tuple .0 projection selecting addr",
        r#"
        pub unsafe fn mmio_read(addr: *const u32) -> u32 {
            let decoy = 0u32;
            // SAFETY: test fixture
            unsafe { core::ptr::read_volatile((addr, &raw const decoy).0) }
        }
        "#,
    ),
];

const REACH_BYPASSES: &[(&str, &str)] = &[
    (
        "unconsumed core::iter::from_fn",
        "pub fn f() { let _ = core::iter::from_fn(|| { target(); None::<()> }); }",
    ),
    (
        "unconsumed core::iter::repeat_with",
        "pub fn f() { let _ = core::iter::repeat_with(|| target()); }",
    ),
    (
        "unconsumed iter().map()",
        "pub fn f(xs: &[u8]) { let _ = xs.iter().map(|_| target()); }",
    ),
    (
        "unconsumed iter().filter()",
        "pub fn f(xs: &[u8]) { let _ = xs.iter().filter(|_| { target(); true }); }",
    ),
    (
        "unconsumed iter().inspect()",
        "pub fn f(xs: &[u8]) { let _ = xs.iter().inspect(|_| target()); }",
    ),
    (
        "dead None.map",
        "pub fn f() { let _ = None::<()>.map(|_| target()); }",
    ),
    (
        "dead None.and_then",
        "pub fn f() { let _ = None::<()>.and_then(|_| { target(); Some(()) }); }",
    ),
    (
        "dead None.inspect",
        "pub fn f() { let _ = None::<()>.inspect(|_| target()); }",
    ),
    (
        "dead Some(_).unwrap_or_else",
        "pub fn f() { let _ = Some(()).unwrap_or_else(|| target()); }",
    ),
    (
        "dead Some(_).or_else",
        "pub fn f() { let _ = Some(()).or_else(|| { target(); Some(()) }); }",
    ),
    (
        "dead Ok(_).map_err",
        "pub fn f() { let _ = Ok::<(), ()>(()).map_err(|_| target()); }",
    ),
    (
        "dead Ok(_).or_else",
        "pub fn f() { let _ = Ok::<(), ()>(()).or_else(|_| { target(); Ok::<(), ()>(()) }); }",
    ),
    (
        "dead Ok(_).inspect_err",
        "pub fn f() { let _ = Ok::<(), ()>(()).inspect_err(|_| target()); }",
    ),
    (
        "dead Err(_).map",
        "pub fn f() { let _ = Err::<(), ()>(()).map(|_| target()); }",
    ),
    (
        "dead Err(_).and_then",
        "pub fn f() { let _ = Err::<(), ()>(()).and_then(|_| { target(); Ok::<(), ()>(()) }); }",
    ),
    (
        "dead Err(_).inspect",
        "pub fn f() { let _ = Err::<(), ()>(()).inspect(|_| target()); }",
    ),
    (
        "local no-op fn with shadowing eager allowlist",
        "pub fn f() { fn with<F>(_: F) {} with(|| target()); }",
    ),
    (
        "same-file no-op fn spawn shadowing eager allowlist",
        "fn spawn<F>(_: F) {} pub fn f() { spawn(|| target()); }",
    ),
    (
        "same-file no-op fn map shadowing allowlist",
        "fn map<F>(_: F) {} pub fn f() { map(|| target()); }",
    ),
];

const REACH_VALID: &[(&str, &str)] = &[
    (
        "consumed xs.iter().map().collect()",
        "pub fn f(xs: &[u8]) { let _: Vec<_> = xs.iter().map(|_| target()).collect(); }",
    ),
    (
        "consumed core::iter::from_fn().next()",
        "pub fn f() { let _ = core::iter::from_fn(|| { target(); None::<()> }).next(); }",
    ),
    (
        "for loop driving core::iter::from_fn",
        "pub fn f() { for _ in core::iter::from_fn(|| Some(target())) {} }",
    ),
    (
        "live Some(()).map",
        "pub fn f() { let _ = Some(()).map(|_| target()); }",
    ),
    (
        "non-shadowed std::thread::spawn",
        "pub fn f() { let _ = std::thread::spawn(|| target()); }",
    ),
];

fn test_part2_match_loop_tuple_value_flow() {
    // 1) Value-flow taint for Expr::Match, Expr::Loop, and unnamed Expr::Field tuple projection
    let mmio_read_contract = DrillContract::new("mmio_part2_value_flow.rs")
        .require_volatile_mmio_fn("mmio_read", "read_volatile", 1);

    for &(desc, src) in VALUE_FLOW_BYPASSES {
        let parsed = ParsedSource::parse_or_panic(src);
        let body = parsed.fn_body("mmio_read").expect("mmio_read");
        assert!(
            !body.has_unsafe_call_with_all_tainted_args(&["read_volatile"], &[&["addr"]]),
            "value-flow taint must reject bypass ({desc})"
        );
    }

    for &(desc, src) in VALUE_FLOW_VALID {
        let parsed = ParsedSource::parse_or_panic(src);
        let body = parsed.fn_body("mmio_read").expect("mmio_read");
        assert!(
            body.has_unsafe_call_with_all_tainted_args(&["read_volatile"], &[&["addr"]]),
            "value-flow taint must accept valid ({desc})"
        );
    }
    assert!(
        mmio_read_contract.verify(VALUE_FLOW_BYPASSES[4].1).is_err(),
        "RequireVolatileMmioFn must reject tuple .1 decoy projection"
    );
    assert!(
        mmio_read_contract.verify(VALUE_FLOW_VALID[2].1).is_ok(),
        "RequireVolatileMmioFn must accept tuple .0 valid projection"
    );
}

fn test_part2_lazy_iterators_and_local_helpers() {
    // 2) Consumption-aware lazy iterators, dead Option/Result combinators, and local-first helper resolution
    for &(desc, src) in REACH_BYPASSES {
        let parsed = ParsedSource::parse_or_panic(src);
        let body = parsed.fn_body("f").expect("fn f");
        assert!(
            !body.contains_reachable_call_in_source(&parsed, "target"),
            "reachability must reject bypass ({desc})"
        );
    }

    for &(desc, src) in REACH_VALID {
        let parsed = ParsedSource::parse_or_panic(src);
        let body = parsed.fn_body("f").expect("fn f");
        assert!(
            body.contains_reachable_call_in_source(&parsed, "target"),
            "reachability must accept valid ({desc})"
        );
    }
}

pub(super) fn run() {
    test_part2_match_loop_tuple_value_flow();
    test_part2_lazy_iterators_and_local_helpers();
}
