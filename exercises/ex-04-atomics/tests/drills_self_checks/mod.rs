//! الاختبارات الذاتية لعقود تدريبات المستوى 4 (`ex-04-atomics`).

pub(crate) mod crate_probes;
pub(crate) mod drivers;

use ex_guard_kit::{BypassCase, BypassMutator};

use super::drill_contract;

const DRILL04_BOX_PIN_BYPASS: &str = r#"
use std::future::Future;

pub fn drive_pinned<F: Future>(fut: F) -> F::Output {
    let _pinned = Box::pin(fut);
    todo!()
}
"#;

const DRILL04_UNSAFE_PIN_BYPASS: &str = r#"
use std::future::Future;
use std::pin::Pin;

pub fn drive_pinned<F: Future>(mut fut: F) -> F::Output {
    let _pinned = unsafe { Pin::new_unchecked(&mut fut) };
    todo!()
}
"#;

pub(crate) const NEGATIVE_AST_CASES: &[(&str, &str, &str)] = &[
    (
        "01_rc_not_send.rs",
        "Rc retained instead of Arc",
        r#"
use std::rc::Rc;
pub fn share_label_across_thread(label: String) -> (String, String) {
    let _r = Rc::new(label);
    todo!()
}
"#,
    ),
    (
        "02_refcell_not_sync.rs",
        "RefCell retained instead of thread-safe interior mutability",
        r#"
use std::cell::RefCell;
use std::sync::Arc;
pub fn concurrent_increment(_iterations: u32) -> u32 {
    let _c = Arc::new(RefCell::new(0u32));
    todo!()
}
"#,
    ),
    (
        "03_scoped_vs_static_lifetime.rs",
        "Arc used instead of thread::scope",
        r#"
use std::sync::Arc;
pub fn parallel_sum<T: Sync>(_data: &[T], _value_of: &(impl Fn(&T) -> u32 + Sync)) -> u32 {
    let _a = Arc::new(0u32);
    todo!()
}
"#,
    ),
    (
        "04_pin_unpin_self_ref.rs",
        "Box::pin(fut) heap pinning bypass",
        DRILL04_BOX_PIN_BYPASS,
    ),
    (
        "04_pin_unpin_self_ref.rs",
        "unsafe Pin::new_unchecked bypass",
        DRILL04_UNSAFE_PIN_BYPASS,
    ),
    (
        "05_mutex_guard_across_await.rs",
        "missing assert_send check",
        r#"
use std::future::Future;
use std::sync::{Arc, Mutex};
pub async fn record_and_yield<Y>(_log: Arc<Mutex<Vec<u32>>>, _item: u32, _y: Y) -> usize
where
    Y: Future<Output = ()> + Send,
{
    todo!()
}
"#,
    ),
];

pub(crate) fn mutated_bypass_cases() -> Vec<BypassCase> {
    let drill04_base = r#"
use std::future::Future;
use std::pin::pin;
pub fn drive_pinned<F: Future>(fut: F) -> F::Output {
    let _pinned = pin!(fut);
    todo!()
}
"#;
    let drill06_base = r#"
use std::sync::Arc;
use std::thread::{self, JoinHandle};
pub struct SpawnPermitPool;
pub fn spawn_with_owned_permit<T, F>(
    _pool: &Arc<SpawnPermitPool>,
    work: F,
) -> Option<JoinHandle<T>>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    let _ = thread::spawn(work);
    todo!()
}
"#;

    let mut cases = BypassMutator::new("04_pin_unpin_self_ref.rs", drill04_base)
        .inject_unsafe_helper("todo!()", "sneaky_unsafe")
        .build();
    BypassMutator::new("06_borrowed_permit_across_spawn.rs", drill06_base)
        .inject_unsafe_block(
            "unsafe lifetime extension bypass",
            "todo!()",
            "let _x = unsafe { 1usize };",
        )
        .inject_unsafe_helper("todo!()", "sneaky_transmute")
        .extend_into(&mut cases);
    cases
}

pub(crate) fn assert_extra_self_checks() {
    assert_drill04_diagnostics();
    assert_valid_drill_fragments();
    crate_probes::assert_crate_encapsulation_and_compile_fail_probes();
}

fn assert_drill04_diagnostics() {
    let drill04_contract = drill_contract("04_pin_unpin_self_ref.rs");
    let box_err = drill04_contract
        .verify(DRILL04_BOX_PIN_BYPASS)
        .expect_err("self-check: Box::pin(fut) must fail Drill 04 contract");
    assert!(
        box_err.contains("Box::pin") && box_err.contains("pin!"),
        "self-check: Drill 04 Box::pin diagnostic must mention Box::pin and pin!: {box_err}"
    );

    let unsafe_err = drill04_contract
        .verify(DRILL04_UNSAFE_PIN_BYPASS)
        .expect_err("self-check: unsafe Pin::new_unchecked must fail Drill 04 contract");
    assert!(
        unsafe_err.contains("unsafe") && unsafe_err.contains("pin!"),
        "self-check: Drill 04 unsafe diagnostic must mention unsafe and pin!: {unsafe_err}"
    );
}

fn assert_valid_drill_fragments() {
    let valid_cases = [
        (
            "01_rc_not_send.rs",
            r#"
use std::sync::Arc;
pub fn share_label_across_thread(label: String) -> (String, String) {
    let _shared = Arc::new(label);
    todo!()
}
"#,
        ),
        (
            "02_refcell_not_sync.rs",
            r#"
use std::sync::atomic::AtomicU32;
pub fn concurrent_increment(_iterations: u32) -> u32 {
    let _c = AtomicU32::new(0);
    todo!()
}
"#,
        ),
        (
            "03_scoped_vs_static_lifetime.rs",
            r#"
use std::thread;
pub fn parallel_sum<T: Sync>(_data: &[T], _value_of: &(impl Fn(&T) -> u32 + Sync)) -> u32 {
    let _ = thread::scope(|_s| todo!());
    todo!()
}
"#,
        ),
        (
            "04_pin_unpin_self_ref.rs",
            r#"
use std::future::Future;
use std::pin::pin;
pub fn drive_pinned<F: Future>(fut: F) -> F::Output {
    let _pinned = pin!(fut);
    todo!()
}
"#,
        ),
        (
            "05_mutex_guard_across_await.rs",
            r#"
use std::future::Future;
use std::sync::{Arc, Mutex};
pub async fn record_and_yield<Y>(_log: Arc<Mutex<Vec<u32>>>, _item: u32, _y: Y) -> usize
where
    Y: Future<Output = ()> + Send,
{
    todo!()
}
pub fn assert_send<F: Future + Send>(_fut: F) -> F { todo!() }
pub fn check<Y: Future<Output = ()> + Send>(log: Arc<Mutex<Vec<u32>>>, item: u32, y: Y) -> impl Future<Output = usize> + Send {
    let _ = assert_send(record_and_yield(log, item, y));
    todo!()
}
"#,
        ),
        (
            "06_borrowed_permit_across_spawn.rs",
            r#"
use std::sync::Arc;
use std::thread::{self, JoinHandle};
pub struct SpawnPermitPool;
pub fn spawn_with_owned_permit<T, F>(
    _pool: &Arc<SpawnPermitPool>,
    work: F,
) -> Option<JoinHandle<T>>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    let _h = thread::spawn(work);
    todo!()
}
"#,
        ),
    ];

    for (drill, valid_src) in valid_cases {
        assert!(
            drill_contract(drill).verify(valid_src).is_ok(),
            "self-check: valid drill source must be accepted for {drill}"
        );
    }
}
