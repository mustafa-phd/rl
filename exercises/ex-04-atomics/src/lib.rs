//! # مختبر المستوى 4: التزامن النظمي، الذرّيات، `Future`/`Pin`، والإجماع الموزَّع
//!
//! الهدف: بناء لبنات التزامن الأساسية للمستوى 4 عبر الدروس `4.1` حتى `4.6` بأمان كامل
//! (`#![cfg_attr(not(all(loom, test)), forbid(unsafe_code))]` مع `#[forbid(unsafe_code)]`
//! على جميع الوحدات الفرعية) ودعم التحقق الشامل من التداخلات عبر `loom`:
//! 1. **درس 4.1 (`threads`):** الاختزال المتوازي عبر `std::thread::scope` (`scoped_parallel_max`)
//!    والضغط العكسي بقناة محدودة `std::sync::mpsc::sync_channel` (`bounded_try_send_and_drain`).
//! 2. **درسا 4.2 و 4.3 (`lib.rs` و `lock_free`):** `BoundedCounter`، `OnceSignal` (نشر قيمة ذرّية
//!    بـ `Relaxed` محمية بآلة حالات `Release`/`Acquire`)، `DropBarrier`، والطابور الحلقي الخالي
//!    من الأقفال (`LockFreeRingQueue`) بضمانات التزامن وترتيب الذاكرة (`Happens-Before`) تحت
//!    التزاحم وفحص النماذج بـ `loom`.
//! 3. **درس 4.4 (`futures`):** تنفيذ `Future::poll` مع `Pin<&mut Self>` (`SumFuture` و `TwoStageStateMachine`)
//!    ومنفّذا الاستطلاع و `Reactor` الآمنان (`poll_to_ready` و `block_on_reactor`).
//! 4. **درسا 4.5 و 4.5ب (`async_locks` و `tokio_patterns` و `durable_queue`):** انضباط تحرير الأقفال عبر `.await` للحفاظ على `Send`
//!    (`push_and_len_send`)، تجميع الإطارات الآمن للإلغاء (`CancelSafeFrameAccumulator` و `select_frame_or_interrupt`)،
//!    نقل `OwnedSemaphorePermit` إلى `spawn_blocking` (`BoundedBlockingExecutor`)، الإغلاق الرشيق (`run_bounded_workers`)،
//!    وطوابير المهام الدائمة المسيَّجة وقطع ذيل `WAL` وتصريف العمّال (`FencedLeaseTracker` و `replay_wal_and_truncate` و `drain_bounded_jobs`).
//! 5. **درس 4.6 (`consensus` و `raft`):** نصاب Raft و BFT وثوابت أمان الانتخاب، وبناء عقدة `RaftNode`
//!    كاملة بالتخزين الدائم (`RaftStorage`) ومحاكاة حقن الأعطال الحتمية عبر 30 بذرة.
//! 6. **تدريبات تشخيص المترجم (`drills/`):** 6 ملفات مستقلة تفشل عمدًا على أخطاء تزامن وملكية حقيقية،
//!    يُتحقّق منها عبر الاختبار `drills_compile_and_pass`.
//! 7. **مشروع المرحلة (`milestone`):** منسّق مهام متزامن ومسيَّج بالنصاب (`src/milestone.rs`) مع فحص `loom`.
//!
//! شغّل الاختبارات من جذر المستودع:
//! ```text
//! cargo test --manifest-path exercises/Cargo.toml -p ex-04-atomics
//! RUSTFLAGS="--cfg loom" cargo test --profile loom --manifest-path exercises/Cargo.toml -p ex-04-atomics
//! ```

#![cfg_attr(not(all(loom, test)), forbid(unsafe_code))]

#[forbid(unsafe_code)]
pub mod async_locks;
#[forbid(unsafe_code)]
pub mod consensus;
#[forbid(unsafe_code)]
pub mod durable_queue;
#[forbid(unsafe_code)]
pub mod futures;
#[forbid(unsafe_code)]
pub mod lock_free;
#[forbid(unsafe_code)]
pub mod milestone;
#[forbid(unsafe_code)]
pub mod raft;
#[forbid(unsafe_code)]
pub mod threads;
#[forbid(unsafe_code)]
pub mod tokio_patterns;

/// طبقة تجريد رقيقة تبدّل بدائيات التزامن بين `std` و `loom` عند التجميع تحت `cfg(all(loom, test))`.
pub(crate) mod sync {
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
}

#[allow(unused_imports)]
use crate::sync::{AtomicU8, AtomicUsize, Ordering, fence};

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

/// إشارة نشر أحادية آمنة بالذرّيات فقط مع عدّة منتجين وقارئين بآلة حالات ذرّية ثلاثية
/// (`EMPTY` -> `PUBLISHING` -> `READY`) تضمن علاقة `Happens-Before` بين النشر والقراءة
/// دون أي `unsafe`: تُكتب `payload` وتُقرأ بترتيب `Ordering::Relaxed` محميةً بإعلان `Release`
/// وقراءة `Acquire` على `state`.
pub struct OnceSignal {
    state: AtomicU8,
    payload: AtomicUsize,
}

impl OnceSignal {
    const EMPTY: u8 = 0;
    const PUBLISHING: u8 = 1;
    const READY: u8 = 2;

    pub fn new() -> Self {
        Self {
            state: AtomicU8::new(Self::EMPTY),
            payload: AtomicUsize::new(0),
        }
    }

    /// انشر `value` مرة واحدة فقط بأمان تام بالذرّيات حتى عند تنافس عدّة خيوط منتجة في آنٍ واحد.
    ///
    /// - يجب أن يفوز منتج واحد فقط بنقل `state` من `EMPTY` إلى `PUBLISHING` ويعيد `true`؛ بينما
    ///   يعيد أي منتج لاحق أو خاسر `false` دون الكتابة فوق `payload` (حتى لو كانت القيمة المنشورة `0`).
    /// - خزّن `value` في `self.payload` بترتيب `Ordering::Relaxed`، ثم أعلن `Self::READY` على
    ///   `self.state` بترتيب `Ordering::Release` لتأسيس علاقة `Happens-Before` مع `try_read`.
    pub fn publish(&self, value: usize) -> bool {
        let _ = (value, Self::EMPTY, Self::PUBLISHING, Self::READY);
        todo!(
            "نفّذ النشر الأحادي المتزامن بآلة الحالات الثلاثية (Relaxed على payload و Release على state)"
        )
    }

    /// اقرأ القيمة المنشورة من `payload` إن كانت الإشارة جاهزة بالفعل (`READY`).
    ///
    /// - افحص `self.state` بترتيب `Ordering::Acquire`، وإذا كانت `Self::READY` اقرأ `self.payload`
    ///   بترتيب `Ordering::Relaxed` وأعد `Some(value)` بضمان `Happens-Before` مع المنتج الفائز.
    /// - أعد `None` ما دامت الإشارة فارغة (`EMPTY`) أو قيد النشر (`PUBLISHING`).
    pub fn try_read(&self) -> Option<usize> {
        let _ = (&self.state, &self.payload, Self::READY);
        todo!(
            "اقرأ القيمة المنشورة عند اكتمال الجاهزية فقط (Acquire على state ثم Relaxed على payload)"
        )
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
            assert_eq!(
                all,
                vec![1, 2],
                "انتهاك ثابت BoundedCounter (max=2): القيم الممنوحة يجب أن تكون [1, 2] بالضبط دون تكرار أو تجاوز، المُلاحظ={all:?}"
            );
            assert_eq!(
                counter.current(),
                2,
                "انتهاك ثابت BoundedCounter: العداد النهائي يجب أن يساوي الحد الأقصى 2، المُلاحظ={}",
                counter.current()
            );
        });
    }

    #[test]
    fn loom_once_signal_publishes_non_atomic_payload_with_release_acquire() {
        loom::model(|| {
            let signal = Arc::new(OnceSignal::new());
            let prod = Arc::clone(&signal);

            let producer = thread::spawn(move || {
                let first = prod.publish(0xCAFE_BABE);
                assert!(
                    first,
                    "انتهاك ثابت OnceSignal: أول عملية publish يجب أن تنجح (المُلاحظ={first})"
                );
                let second = prod.publish(0xDEAD_BEEF);
                assert!(
                    !second,
                    "انتهاك ثابت OnceSignal: ثاني عملية publish يجب أن تُرفَض (المُلاحظ={second})"
                );
            });

            if let Some(v) = signal.try_read() {
                assert_eq!(
                    v, 0xCAFE_BABE,
                    "انتهاك تزامن Release/Acquire في OnceSignal: القارئ رأى قيمة غير مكتملة/مخالفة (المُلاحظ={v:#X}، المتوقّع=0xCAFE_BABE)"
                );
            }

            producer.join().unwrap();
            let final_read = signal.try_read();
            assert_eq!(
                final_read,
                Some(0xCAFE_BABE),
                "انتهاك ثابت OnceSignal بعد اكتمال المنتج: المتوقّع=Some(0xCAFE_BABE)، المُلاحظ={final_read:?}"
            );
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

            assert!(
                w1 ^ w2,
                "انتهاك ثابت الفائز الوحيد في OnceSignal: يجب أن ينجح منتج واحد فقط (w1={w1}, w2={w2})"
            );
            let expected = if w1 { 11 } else { 22 };
            if let Some(observed) = mid_read {
                assert_eq!(
                    observed, expected,
                    "انتهاك تزامن Release/Acquire في القراءة المتزامنة لـ OnceSignal: المُلاحظ={observed}، المتوقّع={expected} (w1={w1}, w2={w2})"
                );
            }
            let final_read = signal.try_read();
            assert_eq!(
                final_read,
                Some(expected),
                "انتهاك ثبات القيمة المنشورة في OnceSignal: المُلاحظ={final_read:?}، المتوقّع=Some({expected}) (w1={w1}, w2={w2})"
            );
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
                    assert_eq!(
                        (a_val, b_val),
                        (101, 202),
                        "انتهاك تزامن DropBarrier (Release -> fence(Acquire)) لدى t1 كمالك أخير: المُلاحظ=({a_val}, {b_val})، المتوقّع=(101, 202)"
                    );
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
                assert_eq!(
                    (a_val, b_val),
                    (101, 202),
                    "انتهاك تزامن DropBarrier (Release -> fence(Acquire)) لدى الخيط الرئيسي كمالك أخير: المُلاحظ=({a_val}, {b_val})، المتوقّع=(101, 202)"
                );
                true
            } else {
                false
            };

            let t1_last = t1.join().unwrap();
            assert!(
                t1_last ^ main_last,
                "انتهاك ثابت المالك الأخير الوحيد في DropBarrier: يجب انتخاب خيط واحد بالضبط (t1_last={t1_last}, main_last={main_last})"
            );
            assert_eq!(
                barrier.remaining(),
                0,
                "انتهاك ثابت عداد DropBarrier بعد تحرير المالكين: المُلاحظ={}",
                barrier.remaining()
            );
        });
    }
}
