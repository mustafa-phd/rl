//! حارس تدريبات المترجم للمستوى 4 (`exercises/ex-04-atomics/drills/*.rs`).
//!
//! مفصول عن `src/lib.rs` مع عقود `DrillContract` وفحوص ذاتية سلبية عبر
//! [`DrillSuite::assert_contract_self_checks`].

#![forbid(unsafe_code)]

use ex_guard_kit::{DrillContract, DrillSuite};

const THREAD_SAFE_INTERIOR_MUT_TYPES: &[&str] = &[
    "Mutex",
    "RwLock",
    "AtomicU32",
    "AtomicU64",
    "AtomicUsize",
    "AtomicI32",
    "AtomicI64",
    "AtomicIsize",
    "AtomicU16",
    "AtomicU8",
    "AtomicBool",
];

fn drill_contract(file_name: &str) -> DrillContract {
    match file_name {
        "01_rc_not_send.rs" => DrillContract::new("01_rc_not_send.rs")
            .require_unique_fn("share_label_across_thread")
            .custom(|parsed, _raw| {
                if parsed.contains_ident("Rc") {
                    return Err(
                        "انتهاك ثابت التدريب 01: يُمنع إبقاء `Rc`؛ استبدله بـ `std::sync::Arc` لمشاركة الملكية عبر الخيوط."
                            .to_string(),
                    );
                }
                if !parsed.contains_ident("Arc") {
                    return Err(
                        "انتهاك ثابت التدريب 01: يجب استخدام `Arc` لمشاركة نفس النص بين الخيطين دون استنساخه."
                            .to_string(),
                    );
                }
                Ok(())
            }),
        "02_refcell_not_sync.rs" => DrillContract::new("02_refcell_not_sync.rs")
            .require_unique_fn("concurrent_increment")
            .custom(|parsed, _raw| {
                if parsed.contains_ident("RefCell") {
                    return Err(
                        "انتهاك ثابت التدريب 02: يُمنع استخدام `RefCell` غير الآمن بين الخيوط (`!Sync`)."
                            .to_string(),
                    );
                }
                if !THREAD_SAFE_INTERIOR_MUT_TYPES
                    .iter()
                    .any(|ident| parsed.contains_ident(ident))
                {
                    return Err(
                        "انتهاك ثابت التدريب 02: يجب استخدام أداة تعديل داخلي آمنة بين الخيوط (`Mutex` أو `RwLock` أو نوع ذرّي مثل `AtomicU32`)."
                            .to_string(),
                    );
                }
                Ok(())
            }),
        "03_scoped_vs_static_lifetime.rs" => DrillContract::new("03_scoped_vs_static_lifetime.rs")
            .require_unique_fn("parallel_sum")
            .custom(|parsed, _raw| {
                if parsed.contains_ident("Arc") {
                    return Err(
                        "انتهاك ثابت التدريب 03: يُمنع التحايل باستخدام `Arc`؛ استعر الشريحة محليًا عبر `std::thread::scope`."
                            .to_string(),
                    );
                }
                let body = parsed.unique_fn_body(
                    "03_scoped_vs_static_lifetime.rs",
                    "parallel_sum",
                )?;
                let uses_thread_scope = body.contains_call("scope")
                    && (parsed.contains_path(&["thread", "scope"])
                        || parsed.has_use_path(&["std", "thread", "scope"])
                        || parsed.has_use_path(&["thread", "scope"]));
                if !uses_thread_scope {
                    return Err(
                        "انتهاك ثابت التدريب 03: يجب استخدام `std::thread::scope` داخل `parallel_sum` لجمع نصفي الشريحة بالتوازي."
                            .to_string(),
                    );
                }
                Ok(())
            }),
        "04_pin_unpin_self_ref.rs" => DrillContract::new("04_pin_unpin_self_ref.rs")
            .require_unique_fn("drive_pinned")
            .custom(|parsed, _raw| {
                let body = parsed.unique_fn_body("04_pin_unpin_self_ref.rs", "drive_pinned")?;
                if parsed.has_any_unsafe_code()
                    || body.is_unsafe_fn()
                    || body.has_unsafe_block()
                    || parsed.contains_call("new_unchecked")
                {
                    return Err(
                        "انتهاك الأمان في التدريب 04: يُمنع استخدام `unsafe` (في أي موضع بالملف) أو `Pin::new_unchecked`؛ ثبّت الـ `Future` على المكدّس بأمان عبر الماكرو `std::pin::pin!`."
                            .to_string(),
                    );
                }
                if parsed.contains_ident("Box") {
                    return Err(
                        "انتهاك التثبيت على المكدّس في التدريب 04: يُمنع التثبيت على الكومة عبر `Box::pin`؛ استخدم الماكرو `std::pin::pin!` للتثبيت الآمن على المكدّس."
                            .to_string(),
                    );
                }
                if !body.contains_macro_call("pin") {
                    return Err(
                        "انتهاك التثبيت على المكدّس في التدريب 04: يجب استدعاء الماكرو `pin!` (مثل `std::pin::pin!(fut)`) داخل `drive_pinned`."
                            .to_string(),
                    );
                }
                Ok(())
            }),
        "05_mutex_guard_across_await.rs" => DrillContract::new("05_mutex_guard_across_await.rs")
            .require_unique_fn("record_and_yield")
            .require_unique_fn("assert_send")
            .custom(|parsed, _raw| {
                if !parsed.contains_call("assert_send") || !parsed.contains_call("record_and_yield")
                {
                    return Err(
                        "انتهاك ثابت التدريب 05: يجب الإبقاء على التحقق من `record_and_yield` عبر `assert_send` لضمان بقاء الـ `Future` محققًا لـ `Send`."
                            .to_string(),
                    );
                }
                Ok(())
            }),
        "06_borrowed_permit_across_spawn.rs" => {
            DrillContract::new("06_borrowed_permit_across_spawn.rs")
                .require_unique_fn("spawn_with_owned_permit")
                .custom(|parsed, _raw| {
                    let body = parsed.unique_fn_body(
                        "06_borrowed_permit_across_spawn.rs",
                        "spawn_with_owned_permit",
                    )?;
                    if parsed.has_any_unsafe_code()
                        || body.is_unsafe_fn()
                        || body.has_unsafe_block()
                    {
                        return Err(
                            "انتهاك الأمان في التدريب 06: يُمنع استخدام `unsafe` (في أي موضع بالملف) لتمديد مدة الصلاحية؛ انقل ملكية `Arc<SpawnPermitPool>` إلى داخل `SpawnPermitGuard`."
                                .to_string(),
                        );
                    }
                    if !parsed.contains_ident("Arc") {
                        return Err(
                            "انتهاك ثابت التدريب 06: يجب استخدام `Arc<SpawnPermitPool>` لنقل ملكية التصريح عبر حدود الخيط."
                                .to_string(),
                        );
                    }
                    if !body.contains_call("spawn") {
                        return Err(
                            "انتهاك ثابت التدريب 06: يجب استدعاء `thread::spawn` داخل `spawn_with_owned_permit` مع نقل التصريح إلى داخل الإغلاق."
                                .to_string(),
                        );
                    }
                    Ok(())
                })
        }
        other => panic!("unexpected drill file name: {other}"),
    }
}

fn assert_drill_contract_self_checks(suite: &DrillSuite) {
    let drill04_box_pin_bypass = r#"
use std::future::Future;

pub fn drive_pinned<F: Future>(fut: F) -> F::Output {
    let _pinned = Box::pin(fut);
    todo!()
}
"#;

    let drill04_unsafe_pin_bypass = r#"
use std::future::Future;
use std::pin::Pin;

pub fn drive_pinned<F: Future>(mut fut: F) -> F::Output {
    let _pinned = unsafe { Pin::new_unchecked(&mut fut) };
    todo!()
}
"#;

    suite.assert_contract_self_checks(&[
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
            drill04_box_pin_bypass,
        ),
        (
            "04_pin_unpin_self_ref.rs",
            "unsafe Pin::new_unchecked bypass",
            drill04_unsafe_pin_bypass,
        ),
        (
            "04_pin_unpin_self_ref.rs",
            "helper fn unsafe bypass outside drive_pinned",
            r#"
use std::future::Future;
use std::pin::pin;
fn sneaky_unsafe() { unsafe { let _ = 1usize; } }
pub fn drive_pinned<F: Future>(fut: F) -> F::Output {
    let _pinned = pin!(fut);
    sneaky_unsafe();
    todo!()
}
"#,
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
        (
            "06_borrowed_permit_across_spawn.rs",
            "unsafe lifetime extension bypass",
            r#"
use std::sync::Arc;
use std::thread::JoinHandle;
pub struct SpawnPermitPool;
pub fn spawn_with_owned_permit<T, F>(
    _pool: &Arc<SpawnPermitPool>,
    _work: F,
) -> Option<JoinHandle<T>>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    let _x = unsafe { 1usize };
    todo!()
}
"#,
        ),
        (
            "06_borrowed_permit_across_spawn.rs",
            "helper fn unsafe lifetime extension bypass outside spawn_with_owned_permit",
            r#"
use std::sync::Arc;
use std::thread::{self, JoinHandle};
pub struct SpawnPermitPool;
fn sneaky_transmute() { unsafe { let _ = 1usize; } }
pub fn spawn_with_owned_permit<T, F>(
    _pool: &Arc<SpawnPermitPool>,
    work: F,
) -> Option<JoinHandle<T>>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    sneaky_transmute();
    let _ = thread::spawn(work);
    todo!()
}
"#,
        ),
    ]);

    let drill04_contract = drill_contract("04_pin_unpin_self_ref.rs");
    let box_err = drill04_contract
        .verify(drill04_box_pin_bypass)
        .expect_err("self-check: Box::pin(fut) must fail Drill 04 contract");
    assert!(
        box_err.contains("Box::pin") && box_err.contains("pin!"),
        "self-check: Drill 04 Box::pin diagnostic must mention Box::pin and pin!: {box_err}"
    );

    let unsafe_err = drill04_contract
        .verify(drill04_unsafe_pin_bypass)
        .expect_err("self-check: unsafe Pin::new_unchecked must fail Drill 04 contract");
    assert!(
        unsafe_err.contains("unsafe") && unsafe_err.contains("pin!"),
        "self-check: Drill 04 unsafe diagnostic must mention unsafe and pin!: {unsafe_err}"
    );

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

#[test]
fn drills_compile_and_pass() {
    let drill_specs: [(&str, &str, &str); 6] = [
        (
            "01_rc_not_send.rs",
            "drill_01",
            r#"
use std::sync::{Arc, Barrier, Mutex, mpsc};
use std::thread;
use std::time::Duration;

fn main() {
    let dynamic_label = format!("payload-{}-{}", std::process::id(), 42);
    let expected = dynamic_label.clone();
    let orig_ptr = dynamic_label.as_ptr() as usize;

    let barrier = Arc::new(Barrier::new(2));
    let worker_tid = Arc::new(Mutex::new(None));
    let main_tid = Arc::new(Mutex::new(None));

    let b_worker = Arc::clone(&barrier);
    let tid_worker = Arc::clone(&worker_tid);
    let b_main = Arc::clone(&barrier);
    let tid_main = Arc::clone(&main_tid);

    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let out = drill_01::share_label_across_thread(
            dynamic_label,
            move |s| {
                assert_eq!(
                    s.as_ptr() as usize,
                    orig_ptr,
                    "يُمنع استنساخ النص؛ يجب مشاركة نفس الحجز عبر Arc"
                );
                *tid_worker.lock().unwrap() = Some(thread::current().id());
                b_worker.wait();
                format!("{s}:worker")
            },
            move |s| {
                assert_eq!(
                    s.as_ptr() as usize,
                    orig_ptr,
                    "يُمنع استنساخ النص في الخيط الرئيسي؛ يجب مشاركة نفس الحجز عبر Arc"
                );
                *tid_main.lock().unwrap() = Some(thread::current().id());
                b_main.wait();
                format!("{s}:main")
            },
        );
        let _ = tx.send(out);
    });

    let (worker_out, main_out) = rx
        .recv_timeout(Duration::from_secs(2))
        .expect("فشل حاجز التزامن في التدريب 01: يجب مشاركة الملكية بالتزامن بين الخيطين");

    assert_eq!(worker_out, format!("{expected}:worker"));
    assert_eq!(main_out, format!("{expected}:main"));
    let w_tid = worker_tid.lock().unwrap().expect("worker thread id missing");
    let m_tid = main_tid.lock().unwrap().expect("main thread id missing");
    assert_ne!(w_tid, m_tid, "يجب أن يعمل on_worker على خيط ثانٍ مختلف");
}
"#,
        ),
        (
            "02_refcell_not_sync.rs",
            "drill_02",
            r#"
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex, mpsc};
use std::thread;
use std::time::Duration;

fn main() {
    for iterations in [75u32, 180u32] {
        let barrier = Arc::new(Barrier::new(2));
        let tids = Arc::new(Mutex::new(HashSet::new()));
        let arrived = Arc::new(AtomicUsize::new(0));
        let barrier_passed = Arc::new(AtomicBool::new(false));
        let step_calls = Arc::new(AtomicUsize::new(0));

        let b = Arc::clone(&barrier);
        let t = Arc::clone(&tids);
        let a = Arc::clone(&arrived);
        let p = Arc::clone(&barrier_passed);
        let s = Arc::clone(&step_calls);

        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let total = drill_02::concurrent_increment(iterations, move || {
                s.fetch_add(1, Ordering::Relaxed);
                let is_new = t.lock().unwrap().insert(thread::current().id());
                if is_new && !p.load(Ordering::Acquire) && a.fetch_add(1, Ordering::AcqRel) < 2 {
                    b.wait();
                    p.store(true, Ordering::Release);
                }
            });
            let _ = tx.send(total);
        });

        let total = rx
            .recv_timeout(Duration::from_secs(2))
            .expect("فشل حاجز التزامن في التدريب 02: يجب تشغيل خيطين متزامنين");

        assert_eq!(total, iterations * 2);
        assert_eq!(step_calls.load(Ordering::Acquire), (iterations * 2) as usize);
        assert!(barrier_passed.load(Ordering::Acquire));
        assert_eq!(tids.lock().unwrap().len(), 2, "يجب أن يعمل التحديث عبر خيطين مختلفين");
    }
}
"#,
        ),
        (
            "03_scoped_vs_static_lifetime.rs",
            "drill_03",
            r#"
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Barrier, Mutex, mpsc};
use std::thread;
use std::time::Duration;

struct NonCloneSlot<'a> {
    value: &'a u32,
}

fn main() {
    let empty: [NonCloneSlot<'_>; 0] = [];
    assert_eq!(drill_03::parallel_sum(&empty, &|slot| *slot.value), 0);

    let odd_backing = [5u32, 10, 15];
    let odd_slots: Vec<NonCloneSlot<'_>> =
        odd_backing.iter().map(|v| NonCloneSlot { value: v }).collect();
    assert_eq!(drill_03::parallel_sum(&odd_slots, &|slot| *slot.value), 30);

    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let backing = [11u32, 23, 37, 41, 53, 67, 79, 89];
        let slots: Vec<NonCloneSlot<'_>> =
            backing.iter().map(|v| NonCloneSlot { value: v }).collect();

        let barrier = Barrier::new(2);
        let tids = Mutex::new(HashSet::new());
        let arrived = AtomicUsize::new(0);
        let barrier_passed = AtomicBool::new(false);

        let sum = drill_03::parallel_sum(&slots, &|slot| {
            let is_new = tids.lock().unwrap().insert(thread::current().id());
            if is_new
                && !barrier_passed.load(Ordering::Acquire)
                && arrived.fetch_add(1, Ordering::AcqRel) < 2
            {
                barrier.wait();
                barrier_passed.store(true, Ordering::Release);
            }
            *slot.value
        });

        let expected: u32 = backing.iter().sum();
        let thread_count = tids.lock().unwrap().len();
        let _ = tx.send((sum, expected, barrier_passed.load(Ordering::Acquire), thread_count));
    });

    let (sum, expected, passed, thread_count) = rx
        .recv_timeout(Duration::from_secs(2))
        .expect("فشل حاجز التزامن في التدريب 03: يجب جمع نصفي الشريحة بالتوازي عبر thread::scope");

    assert_eq!(sum, expected);
    assert!(passed, "يجب أن يلتقي الخيطان عند الحاجز أثناء الجمع المتوازي");
    assert!(thread_count >= 2, "يجب مشاركة خيطين مختلفين في parallel_sum");
}
"#,
        ),
        (
            "04_pin_unpin_self_ref.rs",
            "drill_04",
            r#"
use std::cell::Cell;
use std::future::Future;
use std::marker::PhantomPinned;
use std::pin::Pin;
use std::task::{Context, Poll};

struct PinnedSteps {
    steps_left: Cell<u32>,
    output: u32,
    observed_addr: Cell<usize>,
    _pin: PhantomPinned,
}

impl PinnedSteps {
    fn new(steps: u32, output: u32) -> Self {
        Self {
            steps_left: Cell::new(steps),
            output,
            observed_addr: Cell::new(0),
            _pin: PhantomPinned,
        }
    }
}

impl Future for PinnedSteps {
    type Output = u32;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let addr = (&*self as *const Self) as usize;
        let prev = self.observed_addr.get();
        if prev == 0 {
            self.observed_addr.set(addr);
        } else {
            assert_eq!(prev, addr, "تغيّر عنوان الـ Future المثبّت بين الاستطلاعات");
        }

        let rem = self.steps_left.get();
        if rem == 0 {
            Poll::Ready(self.output)
        } else {
            self.steps_left.set(rem - 1);
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }
}

fn main() {
    assert_eq!(drill_04::drive_pinned(PinnedSteps::new(0, 42)), 42);
    assert_eq!(drill_04::drive_pinned(PinnedSteps::new(3, 91)), 91);
}
"#,
        ),
        (
            "05_mutex_guard_across_await.rs",
            "drill_05",
            r#"
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

fn enforce_send<F: Future + Send>(fut: F) -> F {
    fut
}

struct RealYieldPoint {
    yielded: Arc<AtomicBool>,
    log: Arc<Mutex<Vec<u32>>>,
    polled_once: bool,
}

impl Future for RealYieldPoint {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if !self.polled_once {
            self.polled_once = true;
            assert!(
                self.log.try_lock().is_ok(),
                "يجب تحرير MutexGuard قبل الوصول إلى نقطة التعليق .await"
            );
            cx.waker().wake_by_ref();
            Poll::Pending
        } else {
            self.yielded.store(true, Ordering::Release);
            Poll::Ready(())
        }
    }
}

fn main() {
    let log = Arc::new(Mutex::new(vec![10, 20]));
    let yielded = Arc::new(AtomicBool::new(false));
    let yield_point = RealYieldPoint {
        yielded: Arc::clone(&yielded),
        log: Arc::clone(&log),
        polled_once: false,
    };

    let mut fut = std::pin::pin!(enforce_send(drill_05::record_and_yield(
        Arc::clone(&log),
        30,
        yield_point,
    )));
    let mut cx = Context::from_waker(Waker::noop());

    assert_eq!(
        fut.as_mut().poll(&mut cx),
        Poll::Pending,
        "يجب أن يتوقف record_and_yield فعليًا عند نقطة التعليق yield_point.await"
    );
    assert!(!yielded.load(Ordering::Acquire));
    {
        let guard = log
            .try_lock()
            .expect("يجب أن يكون القفل محرّرًا أثناء التعليق عند .await");
        assert_eq!(*guard, vec![10, 20, 30]);
    }

    assert_eq!(fut.as_mut().poll(&mut cx), Poll::Ready(3));
    assert!(yielded.load(Ordering::Acquire));
    assert_eq!(*log.lock().unwrap(), vec![10, 20, 30]);
}
"#,
        ),
        (
            "06_borrowed_permit_across_spawn.rs",
            "drill_06",
            r#"
use std::sync::{Arc, mpsc};
use std::time::Duration;

fn main() {
    let pool = Arc::new(drill_06::SpawnPermitPool::new(1));
    assert_eq!(pool.active(), 0);

    let (started_tx, started_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();

    let handle = drill_06::spawn_with_owned_permit(&pool, move || {
        started_tx.send(()).unwrap();
        release_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        42usize
    })
    .expect("أول تصريح في مجمّع بسعة 1 يجب أن ينجح");

    started_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("الخيط العامل لم يبدأ خلال المهلة");

    // يجب أن يبقى التصريح محجوزًا داخل الخيط العامل أثناء عمله، وأن يُرفض أي طلب ثانٍ
    assert_eq!(
        pool.active(),
        1,
        "يجب أن يبقى التصريح محجوزًا داخل الخيط العامل حتى انتهائه"
    );
    assert!(
        drill_06::spawn_with_owned_permit(&pool, || 0usize).is_none(),
        "يجب رفض طلب ثانٍ ما دام التصريح الوحيد محجوزًا في الخيط العامل"
    );

    release_tx.send(()).unwrap();
    assert_eq!(handle.join().unwrap(), 42);
    assert_eq!(
        pool.active(),
        0,
        "يجب تحرير التصريح تلقائيًا فور انتهاء الخيط العامل"
    );
}
"#,
        ),
    ];

    let mut suite = DrillSuite::new("ex_04", env!("CARGO_MANIFEST_DIR"));
    for (file_name, crate_name, driver_src) in drill_specs {
        suite = suite.add_lib_with_driver_contract(
            drill_contract(file_name),
            crate_name,
            true,
            driver_src,
        );
    }
    assert_drill_contract_self_checks(&suite);
    suite.run();
}
