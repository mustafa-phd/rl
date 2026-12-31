//! اختبارات انحدار الموجة 8B لحزمة `ex-guard-kit`:
//! - فهرس الماكروهات (`MacroIndex`) وإغلاق تحايلات المقارنة/التصفير عبر الماكرو
//! - مصارف الخرائط (`HashMap`/`BTreeMap`)
//! - نشر نطاق `ConstBoolScope` في تلويث القيم
//! - تصنيف `UnsafeTokenKind` للكتل والسمات المهرَّبة بالماكرو
//! - تشديد `mmio_guard` (تظليل الماكرو ذي المعاملات، UFCS في Rust 2024، وتظليل `eval_volatile_zeroize_fn`)

use ex_guard_kit::ast::ParsedSource;
use ex_guard_kit::contract::DrillContract;
#[cfg(feature = "mmio-guard")]
use ex_guard_kit::mmio_guard::{
    verify_volatile_read_write_guard, verify_volatile_wait_ready_guard,
};
use ex_guard_kit::safety::audit_safety_comments_for_parsed;

fn test_macro_index_catches_secret_eq_bypass() {
    let src = r#"
        macro_rules! sneaky_cmp {
            ($x:expr, $y:expr) => { $x == $y };
        }
        pub fn verify(secret: &[u8], provided: &[u8]) -> bool {
            sneaky_cmp!(secret, provided)
        }
    "#;
    let parsed = ParsedSource::parse(src).expect("parse");
    let body = parsed.fn_body("verify").expect("fn verify");
    assert!(
        body.has_short_circuit_on_tainted_bindings_in_source(
            &parsed,
            &["secret"],
            &[],
            &[],
            &["ct_eq"]
        ),
        "macro-invoked `==` on secret slice must be flagged via MacroIndex"
    );
}

fn test_map_sinks_flag_tainted_keys() {
    let bad_hash = r#"
        use std::collections::HashMap;
        pub fn lookup(map: &mut HashMap<Vec<u8>, u32>, secret: &[u8]) -> Option<u32> {
            map.insert(secret.to_vec(), 1);
            map.get(secret).copied()
        }
    "#;
    let parsed = ParsedSource::parse(bad_hash).expect("parse");
    let body = parsed.fn_body("lookup").expect("fn lookup");
    assert!(
        body.has_short_circuit_on_tainted_bindings(&["secret"], &[], &[], &["ct_eq"]),
        "HashMap::insert/get with secret key must be flagged as timing sink"
    );

    let bad_btree = r#"
        use std::collections::BTreeMap;
        pub fn check(map: &BTreeMap<&[u8], u32>, secret: &[u8]) -> bool {
            BTreeMap::contains_key(map, &secret)
        }
    "#;
    let parsed_bt = ParsedSource::parse(bad_btree).expect("parse");
    let body_bt = parsed_bt.fn_body("check").expect("fn check");
    assert!(
        body_bt.has_short_circuit_on_tainted_bindings(&["secret"], &[], &[], &["ct_eq"]),
        "UFCS BTreeMap::contains_key with secret key must be flagged as timing sink"
    );

    let clean = r#"
        use std::collections::HashMap;
        pub fn lookup_clean(map: &HashMap<&str, u32>, public_id: &str, _secret: &[u8]) -> Option<u32> {
            map.get(public_id).copied()
        }
    "#;
    let parsed_ok = ParsedSource::parse(clean).expect("parse");
    let body_ok = parsed_ok.fn_body("lookup_clean").expect("fn lookup_clean");
    assert!(
        !body_ok.has_short_circuit_on_tainted_bindings(&["_secret"], &[], &[], &["ct_eq"]),
        "non-secret map lookup must not be falsely flagged"
    );
}

fn test_const_bool_scope_in_value_taint() {
    let dead_secret_branch = r#"
        pub fn check(secret: &[u8], other: &[u8]) -> bool {
            const USE_SECRET: bool = false;
            let chosen = if USE_SECRET { secret } else { other };
            chosen == other
        }
    "#;
    let parsed_dead = ParsedSource::parse(dead_secret_branch).expect("parse");
    let body_dead = parsed_dead.fn_body("check").expect("fn check");
    assert!(
        !body_dead.has_short_circuit_on_tainted_bindings(&["secret"], &[], &[], &["ct_eq"]),
        "dead `if false {{ secret }} else {{ other }}` branch must not taint `chosen`"
    );

    let live_secret_branch = r#"
        pub fn check(secret: &[u8], other: &[u8]) -> bool {
            const USE_SECRET: bool = true;
            let chosen = if USE_SECRET { secret } else { other };
            chosen == other
        }
    "#;
    let parsed_live = ParsedSource::parse(live_secret_branch).expect("parse");
    let body_live = parsed_live.fn_body("check").expect("fn check");
    assert!(
        body_live.has_short_circuit_on_tainted_bindings(&["secret"], &[], &[], &["ct_eq"]),
        "live `if true {{ secret }} else {{ other }}` branch must taint `chosen`"
    );
}

fn test_unsafe_token_kind_in_macros() {
    let src = r#"
        macro_rules! wrap_items {
            ($($t:tt)*) => { $($t)* };
        }
        wrap_items! {
            unsafe impl Send for Foo {}
            unsafe extern "C" {
                fn ext_fn();
            }
            #[unsafe(no_mangle)]
            pub extern "C" fn exported() {}
        }
    "#;
    let parsed = ParsedSource::parse(src).expect("parse");
    let findings = audit_safety_comments_for_parsed(src, &parsed);
    assert!(
        findings.len() >= 3,
        "macro-smuggled unsafe impl, unsafe extern, and #[unsafe(...)] without SAFETY comment must all be flagged; got {findings:?}"
    );
}

#[cfg(feature = "mmio-guard")]
fn test_mmio_parameterized_macro_shadowing_rejected() {
    let src = r#"
        macro_rules! read_volatile {
            ($p:expr) => { 0u32 };
        }
        pub struct UartDriver { base: *mut u32 }
        impl UartDriver {
            pub fn read_status(&self) -> u32 {
                unsafe { core::ptr::read_volatile(self.base) }
            }
            pub fn write_byte(&mut self, b: u8) {
                unsafe { core::ptr::write_volatile(self.base, b as u32); }
            }
        }
    "#;
    let parsed = ParsedSource::parse(src).expect("parse");
    let err = verify_volatile_read_write_guard("uart.rs", &parsed)
        .expect_err("parameterized macro shadowing must fail");
    assert!(
        err.contains("read_volatile"),
        "expected read_volatile shadowing diagnostic, got: {err}"
    );
}

#[cfg(feature = "mmio-guard")]
fn test_mmio_accepts_rust2024_ufcs_volatile_calls() {
    let src = r#"
        pub struct UartDriver { base: *mut u32 }
        impl UartDriver {
            pub fn read(&self) -> u32 {
                unsafe { <*const u32>::read_volatile(self.base as *const u32) }
            }
            pub fn write(&mut self, b: u32) {
                unsafe { <*mut u32>::write_volatile(self.base, b); }
            }
            pub fn wait_ready(&self) {
                while self.read() == 0 {
                    core::hint::spin_loop();
                }
            }
        }
    "#;
    let parsed = ParsedSource::parse(src).expect("parse");
    verify_volatile_read_write_guard("uart.rs", &parsed).expect(
        "Rust 2024 UFCS <*const T>::read_volatile / <*mut T>::write_volatile must be accepted",
    );
    verify_volatile_wait_ready_guard("uart.rs", &parsed)
        .expect("wait_ready calling read with spin_loop must be accepted");
}

fn test_volatile_zeroize_fn_rejects_local_shadowing() {
    let shadowed = r#"
        pub fn zeroize_buf(buf: &mut [u8]) {
            fn write_volatile(_p: *mut u8, _v: u8) {}
            for b in buf.iter_mut() {
                write_volatile(b as *mut u8, 0);
            }
            core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        }
    "#;
    let contract =
        DrillContract::new("zeroize.rs").require_volatile_zeroize_fn("zeroize_buf", "buf");
    let res = contract.verify(shadowed);
    assert!(
        res.is_err(),
        "local fn write_volatile shadowing must be rejected by eval_volatile_zeroize_fn"
    );
}

pub fn run() {
    test_macro_index_catches_secret_eq_bypass();
    test_map_sinks_flag_tainted_keys();
    test_const_bool_scope_in_value_taint();
    test_unsafe_token_kind_in_macros();
    #[cfg(feature = "mmio-guard")]
    test_mmio_parameterized_macro_shadowing_rejected();
    #[cfg(feature = "mmio-guard")]
    test_mmio_accepts_rust2024_ufcs_volatile_calls();
    test_volatile_zeroize_fn_rejects_local_shadowing();
}
