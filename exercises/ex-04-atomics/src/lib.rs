//! # مختبر المستوى 4: التزامن النظمي، الذرّيات، `Future`/`Pin`، والإجماع الموزَّع
//!
//! الهدف: بناء لبنات التزامن الأساسية للمستوى 4 بلغة Rust الآمنة (`#![forbid(unsafe_code)]`)
//! وبصفر تبعيات خارجية عبر الدروس `4.1` حتى `4.6`:
//! 1. **درس 4.1 (`threads`):** الاختزال المتوازي عبر `std::thread::scope` (`scoped_parallel_max`)
//!    والضغط العكسي بقناة محدودة `std::sync::mpsc::sync_channel` (`bounded_try_send_and_drain`).
//! 2. **درسا 4.2 و 4.3 (`lib.rs`):** `BoundedCounter` (`compare_exchange_weak`)،
//!    `OnceSignal` (`Release`/`Acquire`)، و `DropBarrier` (`fetch_sub(Release)` + `fence(Acquire)`).
//! 3. **درس 4.4 (`futures`):** تنفيذ `Future::poll` مع `Pin<&mut Self>` (`SumFuture`)
//!    ومنفّذ استطلاع آمن بصفر `unsafe` (`poll_to_ready` عبر `Waker::noop()`).
//! 4. **درس 4.5 (`async_locks`):** تحرير `MutexGuard` قبل `.await` للحفاظ على `Send`
//!    (`push_and_len_send`).
//! 5. **درس 4.6 (`consensus`):** نصاب Raft و BFT (`raft_quorum` و `bft_quorum`)
//!    وثوابت أمان الانتخاب والمحاكاة الحتمية بالبذرة (`ElectionSafetyTracker` و `seeded_dst_election_trace`).
//!
//! شغّل الاختبارات من جذر المستودع:
//! ```text
//! cargo test --manifest-path exercises/Cargo.toml -p ex-04-atomics
//! ```

#![forbid(unsafe_code)]

pub mod async_locks;
pub mod consensus;
pub mod futures;
pub mod threads;

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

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

    /// حاول زيادة العدّاد بمقدار 1 ذرّيًا دون تجاوز `self.max`.
    ///
    /// - إذا كانت القيمة الحالية `< self.max`، زدها بمقدار 1 وأعد `Some(new_value)`.
    /// - إذا بلغت السقف `self.max`، أعد `None`.
    ///
    /// تلميح: استخدم حلقة `compare_exchange_weak` مع `Ordering::AcqRel` للنجاح
    /// و `Ordering::Acquire` للفشل.
    pub fn try_increment(&self) -> Option<usize> {
        todo!("نفّذ حلقة compare_exchange_weak لعدم تجاوز self.max تحت التزاحم")
    }
}

/// إشارة نشر أحادية باستخدام `Release` عند النشر و `Acquire` عند القراءة.
pub struct OnceSignal {
    ready: AtomicBool,
    payload: AtomicUsize,
}

impl OnceSignal {
    pub fn new() -> Self {
        Self {
            ready: AtomicBool::new(false),
            payload: AtomicUsize::new(0),
        }
    }

    /// انشر `value` مرة واحدة فقط.
    ///
    /// - إذا لم يُنشر شيء سابقًا: خزّن `payload` ثم بدّل `ready` من `false` إلى `true`
    ///   بترتيب `Ordering::Release` وأعد `true`.
    /// - إذا نُشر سابقًا: لا تعدّل القيمة وأعد `false`.
    #[allow(unused_variables)]
    pub fn publish(&self, value: usize) -> bool {
        todo!("خزّن القيمة وانشر العلم بترتيب Release مرة واحدة فقط")
    }

    /// اقرأ القيمة المنشورة إذا كان العلم مفعّلًا بترتيب `Ordering::Acquire`.
    pub fn try_read(&self) -> Option<usize> {
        let _ = (&self.ready, &self.payload);
        todo!("تحقق من ready بترتيب Acquire ثم أعد payload")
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
    /// - استخدم `fetch_sub(1, Ordering::Release)`.
    /// - إذا كانت القيمة السابقة تساوي `1`، نفّذ `std::sync::atomic::fence(Ordering::Acquire)`
    ///   وأعد `true` (هذا الخيط هو المالك الأخير).
    /// - وإلا أعد `false`.
    pub fn release_one(&self) -> bool {
        todo!("نفّذ fetch_sub(1, Release) مع fence(Acquire) للمالك الأخير فقط")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    #[test]
    fn bounded_counter_never_exceeds_max_under_contention() {
        let counter = BoundedCounter::new(50);
        let successes = AtomicUsize::new(0);

        thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| {
                    for _ in 0..30 {
                        if let Some(v) = counter.try_increment() {
                            assert!(v <= counter.max());
                            successes.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                });
            }
        });

        assert_eq!(counter.current(), 50);
        assert_eq!(successes.load(Ordering::Relaxed), 50);
        assert_eq!(counter.try_increment(), None);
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
    fn drop_barrier_elects_exactly_one_last_owner() {
        let barrier = DropBarrier::new(16);
        let last_owner_count = AtomicUsize::new(0);

        thread::scope(|s| {
            for _ in 0..16 {
                s.spawn(|| {
                    if barrier.release_one() {
                        last_owner_count.fetch_add(1, Ordering::Relaxed);
                    }
                });
            }
        });

        assert_eq!(barrier.remaining(), 0);
        assert_eq!(last_owner_count.load(Ordering::Relaxed), 1);
    }
}
