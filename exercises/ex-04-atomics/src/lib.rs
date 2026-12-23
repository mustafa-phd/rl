//! # مختبر المستوى 4: التزامن النظمي، الذرّيات، `Future`/`Pin`، والإجماع الموزَّع
//!
//! الهدف: بناء لبنات التزامن الأساسية للمستوى 4 عبر الدروس `4.1` حتى `4.6` مع عزل `unsafe`
//! حصريًا داخل `OnceSignal` (مع تعليقات `// SAFETY:` صريحة وإلزام `#[forbid(unsafe_code)]`
//! على جميع الوحدات الأخرى) ودعم التحقق الشامل من التداخلات عبر `loom`:
//! 1. **درس 4.1 (`threads`):** الاختزال المتوازي عبر `std::thread::scope` (`scoped_parallel_max`)
//!    والضغط العكسي بقناة محدودة `std::sync::mpsc::sync_channel` (`bounded_try_send_and_drain`).
//! 2. **درسا 4.2 و 4.3 (`lib.rs`):** `BoundedCounter`، `OnceSignal` (نشر بيانات غير ذرّية عبر
//!    `UnsafeCell`)، و `DropBarrier` بضمانات التزامن وترتيب الذاكرة (`Happens-Before`) تحت التزاحم
//!    وفحص النماذج بـ `loom`.
//! 3. **درس 4.4 (`futures`):** تنفيذ `Future::poll` مع `Pin<&mut Self>` (`SumFuture` و `TwoStageStateMachine`)
//!    ومنفّذا الاستطلاع والمفاعل الآمنان (`poll_to_ready` و `block_on_reactor`).
//! 4. **درس 4.5 (`async_locks`):** انضباط تحرير الأقفال عبر `.await` للحفاظ على `Send`
//!    (`push_and_len_send`) وتجميع الإطارات الآمن للإلغاء (`CancelSafeFrameAccumulator` و `CancelSafeFrameFuture`).
//! 5. **درس 4.6 (`consensus`):** نصاب Raft و BFT (`raft_quorum` و `bft_quorum`)
//!    وثوابت أمان الانتخاب والمحاكاة الحتمية بالبذرة (`ElectionSafetyTracker` و `seeded_dst_election_trace`).
//! 6. **تدريبات تشخيص المترجم (`drills/`):** 5 ملفات مستقلة تفشل عمدًا على أخطاء تزامن حقيقية،
//!    يُتحقّق منها عبر الاختبار `drills_compile_and_pass`.
//! 7. **مشروع المرحلة (`milestone`):** منسّق مهام متزامن ومسيَّج بالنصاب (`src/milestone.rs`).
//!
//! شغّل الاختبارات من جذر المستودع:
//! ```text
//! cargo test --manifest-path exercises/Cargo.toml -p ex-04-atomics
//! RUSTFLAGS="--cfg loom" cargo test --release --manifest-path exercises/Cargo.toml -p ex-04-atomics
//! ```

#[forbid(unsafe_code)]
pub mod async_locks;
#[forbid(unsafe_code)]
pub mod consensus;
#[forbid(unsafe_code)]
pub mod futures;
#[forbid(unsafe_code)]
pub mod milestone;
#[forbid(unsafe_code)]
pub mod threads;

/// طبقة تجريد رقيقة تبدّل بدائيات التزامن بين `std` و `loom` عند التجميع تحت `cfg(all(loom, test))`.
mod sync {
    #[cfg(all(loom, test))]
    pub use loom::cell::UnsafeCell;
    #[cfg(all(loom, test))]
    pub use loom::sync::Arc;
    #[cfg(all(loom, test))]
    #[allow(unused_imports)]
    pub use loom::sync::atomic::{AtomicU8, AtomicUsize, Ordering, fence};
    #[cfg(all(loom, test))]
    pub use loom::thread;

    #[cfg(not(all(loom, test)))]
    #[allow(unused_imports)]
    pub use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering, fence};

    #[cfg(not(all(loom, test)))]
    #[derive(Debug)]
    pub struct UnsafeCell<T>(std::cell::UnsafeCell<T>);

    #[cfg(not(all(loom, test)))]
    impl<T> UnsafeCell<T> {
        pub fn new(data: T) -> Self {
            Self(std::cell::UnsafeCell::new(data))
        }

        #[allow(dead_code)]
        pub fn with<R>(&self, f: impl FnOnce(*const T) -> R) -> R {
            f(self.0.get())
        }

        #[allow(dead_code)]
        pub fn with_mut<R>(&self, f: impl FnOnce(*mut T) -> R) -> R {
            f(self.0.get())
        }
    }
}

#[allow(unused_imports)]
use crate::sync::{AtomicU8, AtomicUsize, Ordering, UnsafeCell, fence};

/// عدّاد ذرّي خالٍ من الأقفال لا يتجاوز السقف `max` أبدًا تحت تزاحم الخيوط.
pub struct BoundedCounter {
    count: AtomicUsize,
    max: usize,
}

impl BoundedCounter {
    pub fn new(max: usize) -> Self {
        Self {
            count: AtomicUsize::new(0),
            max,
        }
    }

    pub fn current(&self) -> usize {
        self.count.load(Ordering::Acquire)
    }

    pub fn max(&self) -> usize {
        self.max
    }

    /// حاول زيادة العدّاد بمقدار 1 ذرّيًا دون تجاوز `self.max` تحت التزاحم المتزامن.
    ///
    /// - إذا كانت القيمة الحالية `< self.max`، زدها بمقدار 1 وأعد `Some(new_value)`
    ///   بحيث يحصل كل خيط فائز على رقم فريد ضمن `1..=self.max`.
    /// - إذا بلغت السقف `self.max`، أعد `None` دون تجاوز السقف أبدًا.
    /// - يجب أن تكون العملية خالية من الأقفال وبترتيب ذاكرة يضمن رؤية القيم المحدّثة عبر الخيوط.
    pub fn try_increment(&self) -> Option<usize> {
        todo!("نفّذ زيادة ذرّية محدودة بسقف self.max تحت التزاحم")
    }
}

/// إشارة نشر أحادية آمنة لبيانات غير ذرّية عبر `UnsafeCell` مع عدّة منتجين وقارئين
/// بآلة حالات ذرّية ثلاثية (`EMPTY` -> `PUBLISHING` -> `READY`) تضمن علاقة `Happens-Before`
/// بين النشر والقراءة (ويُحصَر `unsafe` داخل هذه البنية فقط مع تعليقات `// SAFETY:` صريحة).
pub struct OnceSignal {
    state: AtomicU8,
    payload: UnsafeCell<usize>,
}

// SAFETY: يمتلك المنتج الوحيد الذي ينجح في نقل `state` من `EMPTY` إلى `PUBLISHING` حق الكتابة
// الحصري في `payload` قبل إعلان `READY` بترتيب `Release`؛ ولا يقرأ أي مستهلك من `payload` إلا
// بعد ملاحظة `READY` بترتيب `Acquire`، مما يؤسس علاقة Happens-Before تمنع أي سباق بيانات.
unsafe impl Sync for OnceSignal {}

impl OnceSignal {
    const EMPTY: u8 = 0;
    const PUBLISHING: u8 = 1;
    const READY: u8 = 2;

    pub fn new() -> Self {
        Self {
            state: AtomicU8::new(Self::EMPTY),
            payload: UnsafeCell::new(0),
        }
    }

    /// انشر `value` مرة واحدة فقط بأمان داخل `UnsafeCell` حتى عند تنافس عدّة خيوط منتجة في آنٍ واحد.
    ///
    /// - يجب أن يفوز منتج واحد فقط ويعيد `true`؛ بينما يعيد أي منتج لاحق أو خاسر `false`
    ///   دون الكتابة فوق `payload` (حتى لو كانت القيمة المنشورة `0`).
    /// - استخدم واجهة `self.payload.with_mut(...)` (مع تعليق `// SAFETY:`) حتى يتحقّق `loom`
    ///   من عدم وجود سباق بيانات، وأسّس علاقة `Happens-Before` مع `try_read` عند إعلان الجاهزية.
    pub fn publish(&self, value: usize) -> bool {
        let _ = (value, Self::EMPTY, Self::PUBLISHING, Self::READY);
        todo!("نفّذ النشر الأحادي المتزامن عبر UnsafeCell بآلة الحالات الثلاثية وترتيب ذاكرة سليم")
    }

    /// اقرأ القيمة المنشورة من `UnsafeCell` إن كانت الإشارة جاهزة بالفعل (`READY`).
    ///
    /// - أعد `Some(value)` عبر `self.payload.with(...)` (مع تعليق `// SAFETY:`) فقط بعد اكتمال
    ///   نشر القيمة بضمان `Happens-Before` مع المنتج الفائز.
    /// - أعد `None` ما دامت الإشارة فارغة أو قيد النشر.
    pub fn try_read(&self) -> Option<usize> {
        let _ = (&self.state, &self.payload, Self::READY);
        todo!("اقرأ القيمة المنشورة بأمان من UnsafeCell عند اكتمال الجاهزية فقط")
    }
}

impl Default for OnceSignal {
    fn default() -> Self {
        Self::new()
    }
}

/// حاجز إسقاط بأسلوب `Arc`: يُعيد `true` للخيط الأخير فقط الذي يُنقص العداد من `1` إلى `0`.
pub struct DropBarrier {
    refs: AtomicUsize,
}

impl DropBarrier {
    pub fn new(initial_refs: usize) -> Self {
        Self {
            refs: AtomicUsize::new(initial_refs),
        }
    }

    pub fn remaining(&self) -> usize {
        self.refs.load(Ordering::Acquire)
    }

    /// أنقص عداد المراجع بمقدار 1 بأسلوب `Arc::drop`:
    ///
    /// - الخيط الوحيد الذي ينقص العدّاد من `1` إلى `0` يعيد `true` (المالك الأخير) ويجب أن
    ///   يؤسّس ترتيب الذاكرة علاقة `Happens-Before` مع جميع عمليات التحرير السابقة عبر كل الخيوط
    ///   (استخدم `fence` المستورد من `crate::sync` حتى يرصد `loom` الحاجز).
    /// - جميع الخيوط الأخرى تعيد `false` مع تجنّب حاجز قراءة غير ضروري على المسار السريع.
    pub fn release_one(&self) -> bool {
        todo!("نفّذ إنقاص العدّاد وانتخاب المالك الأخير بضمان Happens-Before")
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use std::sync::Barrier;
    use std::sync::atomic::AtomicBool;
    use std::thread;

    #[test]
    fn bounded_counter_never_exceeds_max_under_contention() {
        let counter = BoundedCounter::new(50);
        let successes = AtomicUsize::new(0);
        let sum = AtomicUsize::new(0);
        let done = AtomicBool::new(false);

        thread::scope(|s| {
            let observer = s.spawn(|| {
                loop {
                    let current = counter.current();
                    assert!(
                        current <= 50,
                        "القيمة الحالية {current} يجب ألا تتجاوز السقف 50 أثناء التزاحم"
                    );
                    if done.load(Ordering::Acquire) {
                        break;
                    }
                    thread::yield_now();
                }
            });

            let mut workers = Vec::with_capacity(8);
            for _ in 0..8 {
                workers.push(s.spawn(|| {
                    for _ in 0..30 {
                        if let Some(v) = counter.try_increment() {
                            assert!(
                                v >= 1 && v <= counter.max(),
                                "القيمة المُعادة {v} يجب أن تكون ضمن النطاق 1..={}",
                                counter.max()
                            );
                            successes.fetch_add(1, Ordering::Relaxed);
                            sum.fetch_add(v, Ordering::Relaxed);
                        }
                    }
                }));
            }

            let worker_results: Vec<_> = workers.into_iter().map(|h| h.join()).collect();
            done.store(true, Ordering::Release);
            observer.join().unwrap();
            for result in worker_results {
                result.unwrap();
            }
        });

        assert_eq!(counter.current(), 50);
        assert_eq!(successes.load(Ordering::Relaxed), 50);
        assert_eq!(
            sum.load(Ordering::Relaxed),
            1275,
            "مجموع القيم الفريدة من 1 إلى 50 يجب أن يساوي 1275"
        );
        assert_eq!(counter.try_increment(), None);

        let zero_counter = BoundedCounter::new(0);
        assert_eq!(zero_counter.current(), 0);
        assert_eq!(zero_counter.try_increment(), None);
        assert_eq!(zero_counter.current(), 0);
    }

    #[test]
    fn once_signal_publishes_value_across_threads() {
        let signal = OnceSignal::new();
        assert_eq!(signal.try_read(), None);

        thread::scope(|s| {
            let producer = s.spawn(|| {
                assert!(signal.publish(2024));
                assert!(!signal.publish(9999));
            });

            let consumer = s.spawn(|| {
                loop {
                    if let Some(v) = signal.try_read() {
                        return v;
                    }
                    thread::yield_now();
                }
            });

            producer.join().unwrap();
            assert_eq!(consumer.join().unwrap(), 2024);
        });
    }

    #[test]
    fn once_signal_publishes_zero_payload_across_threads() {
        let signal = OnceSignal::new();
        assert_eq!(signal.try_read(), None);

        thread::scope(|s| {
            let producer = s.spawn(|| {
                assert!(signal.publish(0));
                assert!(!signal.publish(1));
            });

            let consumer = s.spawn(|| {
                loop {
                    if let Some(v) = signal.try_read() {
                        return v;
                    }
                    thread::yield_now();
                }
            });

            producer.join().unwrap();
            assert_eq!(consumer.join().unwrap(), 0);
        });

        assert_eq!(signal.try_read(), Some(0));
    }

    #[test]
    fn once_signal_allows_exactly_one_winner_under_multi_producer_contention() {
        const PRODUCERS: usize = 8;
        const READERS: usize = 4;

        for round in 0..32 {
            let signal = OnceSignal::new();
            let barrier = Barrier::new(PRODUCERS + READERS);

            thread::scope(|s| {
                let signal_ref = &signal;
                let barrier_ref = &barrier;
                let mut producer_handles = Vec::with_capacity(PRODUCERS);
                for id in 0..PRODUCERS {
                    let value = 1_000 + round * 100 + id;
                    producer_handles.push(s.spawn(move || {
                        barrier_ref.wait();
                        if signal_ref.publish(value) {
                            Some(value)
                        } else {
                            None
                        }
                    }));
                }

                let mut reader_handles = Vec::with_capacity(READERS);
                for _ in 0..READERS {
                    reader_handles.push(s.spawn(move || {
                        barrier_ref.wait();
                        loop {
                            if let Some(v) = signal_ref.try_read() {
                                return v;
                            }
                            thread::yield_now();
                        }
                    }));
                }

                let winners: Vec<usize> = producer_handles
                    .into_iter()
                    .filter_map(|h| h.join().unwrap())
                    .collect();
                assert_eq!(winners.len(), 1, "يجب أن ينجح منتج واحد فقط في النشر");

                let expected = winners[0];
                for h in reader_handles {
                    assert_eq!(
                        h.join().unwrap(),
                        expected,
                        "يجب أن يرى القارئ قيمة المنتج الفائز بالضبط"
                    );
                }
                assert_eq!(signal.try_read(), Some(expected));
            });
        }
    }

    #[test]
    fn drop_barrier_elects_exactly_one_last_owner() {
        let barrier = DropBarrier::new(16);
        let work_done = AtomicUsize::new(0);
        let last_owner_count = AtomicUsize::new(0);

        thread::scope(|s| {
            for _ in 0..16 {
                s.spawn(|| {
                    work_done.fetch_add(1, Ordering::Relaxed);
                    if barrier.release_one() {
                        assert_eq!(
                            barrier.remaining(),
                            0,
                            "يجب أن يصل العداد إلى 0 عند انتخاب المالك الأخير"
                        );
                        assert_eq!(
                            work_done.load(Ordering::Relaxed),
                            16,
                            "يجب أن يرى المالك الأخير جميع أعمال الخيوط الـ 16 بعد Release و fence(Acquire)"
                        );
                        last_owner_count.fetch_add(1, Ordering::Relaxed);
                    }
                });
            }
        });

        assert_eq!(barrier.remaining(), 0);
        assert_eq!(last_owner_count.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn drop_barrier_sequential_boundary_counts() {
        let single = DropBarrier::new(1);
        assert_eq!(single.remaining(), 1);
        assert!(single.release_one());
        assert_eq!(single.remaining(), 0);

        let pair = DropBarrier::new(2);
        assert_eq!(pair.remaining(), 2);
        assert!(!pair.release_one());
        assert_eq!(pair.remaining(), 1);
        assert!(pair.release_one());
        assert_eq!(pair.remaining(), 0);
    }

    #[test]
    fn drills_compile_and_pass() {
        use std::fs;
        use std::path::Path;
        use std::process::Command;

        let drills_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("drills");
        let drill_specs: [(&str, &str, &str); 5] = [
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
        ];

        let out_dir = std::env::temp_dir().join(format!(
            "ex_04_drills_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        fs::create_dir_all(&out_dir).expect("إنشاء مجلد مؤقت لترجمة التدريبات");

        let mut failures = Vec::new();
        for (file_name, crate_name, driver_src) in drill_specs {
            let src_path = drills_dir.join(file_name);
            let rlib_path = out_dir.join(format!("lib{crate_name}.rlib"));

            let compile_lib = Command::new("rustc")
                .args([
                    "--crate-type",
                    "lib",
                    "--edition",
                    "2024",
                    "-F",
                    "unsafe_code",
                    "-D",
                    "warnings",
                    "--crate-name",
                    crate_name,
                ])
                .arg(&src_path)
                .arg("-o")
                .arg(&rlib_path)
                .output()
                .expect("فشل تشغيل rustc لترجمة مكتبة التدريب");

            if !compile_lib.status.success() {
                let stderr = String::from_utf8_lossy(&compile_lib.stderr);
                failures.push(format!("[{file_name}] فشل ترجمة التدريب:\n{stderr}"));
                continue;
            }

            let driver_rs = out_dir.join(format!("{crate_name}_driver.rs"));
            let driver_bin = out_dir.join(format!("{crate_name}_driver"));
            fs::write(&driver_rs, driver_src).expect("كتابة سائق اختبار التدريب");

            let extern_arg = format!("{crate_name}={}", rlib_path.display());
            let compile_driver = Command::new("rustc")
                .args(["--edition", "2024", "-D", "warnings", "--extern"])
                .arg(&extern_arg)
                .arg(&driver_rs)
                .arg("-o")
                .arg(&driver_bin)
                .output()
                .expect("فشل تشغيل rustc لترجمة سائق التدريب");

            if !compile_driver.status.success() {
                let stderr = String::from_utf8_lossy(&compile_driver.stderr);
                failures.push(format!(
                    "[{file_name}] فشل تحقق عقد الأنواع في سائق الاختبار:\n{stderr}"
                ));
                continue;
            }

            let run = Command::new(&driver_bin)
                .output()
                .expect("فشل تشغيل سائق اختبار التدريب");
            if !run.status.success() {
                let stderr = String::from_utf8_lossy(&run.stderr);
                failures.push(format!("[{file_name}] فشل التشغيل السلوكي:\n{stderr}"));
            }
        }

        let _ = fs::remove_dir_all(&out_dir);

        assert!(
            failures.is_empty(),
            "توجد تدريبات غير مُصلَحة في drills/:\n\n{}",
            failures.join("\n---\n")
        );
    }
}

#[cfg(all(loom, test))]
mod loom_tests {
    use super::*;
    use crate::sync::{Arc, UnsafeCell, thread};

    #[test]
    fn loom_bounded_counter_never_exceeds_max() {
        loom::model(|| {
            let counter = Arc::new(BoundedCounter::new(2));
            let c1 = Arc::clone(&counter);
            let c2 = Arc::clone(&counter);

            let t1 = thread::spawn(move || {
                let mut wins = Vec::new();
                while let Some(v) = c1.try_increment() {
                    wins.push(v);
                }
                wins
            });

            let t2 = thread::spawn(move || {
                let mut wins = Vec::new();
                while let Some(v) = c2.try_increment() {
                    wins.push(v);
                }
                wins
            });

            let mut all = t1.join().unwrap();
            all.extend(t2.join().unwrap());
            all.sort_unstable();
            assert_eq!(all, vec![1, 2]);
            assert_eq!(counter.current(), 2);
        });
    }

    #[test]
    fn loom_once_signal_publishes_non_atomic_payload_with_release_acquire() {
        loom::model(|| {
            let signal = Arc::new(OnceSignal::new());
            let prod = Arc::clone(&signal);

            let producer = thread::spawn(move || {
                assert!(prod.publish(0xCAFE_BABE));
                assert!(!prod.publish(0xDEAD_BEEF));
            });

            if let Some(v) = signal.try_read() {
                assert_eq!(v, 0xCAFE_BABE);
            }

            producer.join().unwrap();
            assert_eq!(signal.try_read(), Some(0xCAFE_BABE));
        });
    }

    #[test]
    fn loom_once_signal_allows_single_winner_under_two_producers() {
        loom::model(|| {
            let signal = Arc::new(OnceSignal::new());
            let p1 = Arc::clone(&signal);
            let p2 = Arc::clone(&signal);

            let t1 = thread::spawn(move || p1.publish(11));
            let t2 = thread::spawn(move || p2.publish(22));

            let mid_read = signal.try_read();
            let w1 = t1.join().unwrap();
            let w2 = t2.join().unwrap();

            assert!(w1 ^ w2, "يجب أن ينجح منتج واحد فقط في النشر");
            let expected = if w1 { 11 } else { 22 };
            if let Some(observed) = mid_read {
                assert_eq!(observed, expected);
            }
            assert_eq!(signal.try_read(), Some(expected));
        });
    }

    #[test]
    fn loom_drop_barrier_synchronizes_non_atomic_writes_before_last_owner() {
        loom::model(|| {
            let barrier = Arc::new(DropBarrier::new(2));
            let cell_a = Arc::new(UnsafeCell::new(0usize));
            let cell_b = Arc::new(UnsafeCell::new(0usize));

            let b1 = Arc::clone(&barrier);
            let a1 = Arc::clone(&cell_a);
            let b_cell_1 = Arc::clone(&cell_b);

            let t1 = thread::spawn(move || {
                a1.with_mut(|ptr| {
                    // SAFETY: الخيط t1 وحده يكتب في cell_a قبل استدعاء release_one.
                    unsafe {
                        *ptr = 101;
                    }
                });
                if b1.release_one() {
                    let a_val = a1.with_mut(|ptr| {
                        // SAFETY: t1 هو المالك الأخير بعد Release -> fence(Acquire).
                        unsafe { *ptr }
                    });
                    let b_val = b_cell_1.with_mut(|ptr| {
                        // SAFETY: t1 هو المالك الأخير بعد Release -> fence(Acquire).
                        unsafe { *ptr }
                    });
                    assert_eq!((a_val, b_val), (101, 202));
                    true
                } else {
                    false
                }
            });

            cell_b.with_mut(|ptr| {
                // SAFETY: الخيط الرئيسي وحده يكتب في cell_b قبل استدعاء release_one.
                unsafe {
                    *ptr = 202;
                }
            });
            let main_last = if barrier.release_one() {
                let a_val = cell_a.with_mut(|ptr| {
                    // SAFETY: الخيط الرئيسي هو المالك الأخير بعد Release -> fence(Acquire).
                    unsafe { *ptr }
                });
                let b_val = cell_b.with_mut(|ptr| {
                    // SAFETY: الخيط الرئيسي هو المالك الأخير بعد Release -> fence(Acquire).
                    unsafe { *ptr }
                });
                assert_eq!((a_val, b_val), (101, 202));
                true
            } else {
                false
            };

            let t1_last = t1.join().unwrap();
            assert!(t1_last ^ main_last, "يجب انتخاب مالك أخير واحد بالضبط");
            assert_eq!(barrier.remaining(), 0);
        });
    }
}
