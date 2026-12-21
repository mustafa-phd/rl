//! # مختبر المستوى 4 (درس 4.2): حلقات CAS، النشر عبر `UnsafeCell`، وفحص النماذج بـ `loom`
//!
//! توفّر هذه الحزمة المعزولة عن `tokio` تطبيقات عملية قابلة للتنفيذ والتحقق الشامل بـ `loom`:
//! 1. [`BoundedCounter`]: عدّاد خالٍ من الأقفال بحلقة `compare_exchange_weak` (`AcqRel`/`Acquire`).
//! 2. [`oneshot`]: قناة نشر لمرة واحدة لبيانات غير ذرّية عبر `UnsafeCell<Option<T>>`
//!    و `AtomicBool` (`Release`/`Acquire`) مع حدود `Send` و `Sync` السليمة.
//!
//! شغّل اختبارات `std` الافتراضية:
//! ```text
//! cargo test --locked --manifest-path examples/Cargo.toml -p level-04-loom
//! ```
//!
//! شغّل فحص التداخلات الشامل بـ `loom`:
//! ```text
//! RUSTFLAGS="--cfg loom" cargo test --locked --release --manifest-path examples/Cargo.toml -p level-04-loom
//! ```

/// طبقة تجريد رقيقة تبدّل بدائيات التزامن بين `std` و `loom` عند التجميع تحت `cfg(all(loom, test))`.
mod sync {
    #[cfg(all(loom, test))]
    pub use loom::cell::UnsafeCell;
    #[cfg(all(loom, test))]
    pub use loom::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    #[cfg(all(loom, test))]
    pub use loom::sync::Arc;
    #[cfg(all(loom, test))]
    pub use loom::thread;

    #[cfg(not(all(loom, test)))]
    pub use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    #[cfg(not(all(loom, test)))]
    pub use std::sync::Arc;
    #[cfg(not(all(loom, test)))]
    pub use std::thread;

    #[cfg(not(all(loom, test)))]
    #[derive(Debug)]
    pub struct UnsafeCell<T>(std::cell::UnsafeCell<T>);

    #[cfg(not(all(loom, test)))]
    impl<T> UnsafeCell<T> {
        pub fn new(data: T) -> Self {
            Self(std::cell::UnsafeCell::new(data))
        }

        pub fn with_mut<R>(&self, f: impl FnOnce(*mut T) -> R) -> R {
            f(self.0.get())
        }
    }
}

use crate::sync::{thread, Arc, AtomicBool, AtomicUsize, Ordering, UnsafeCell};

/// عدّاد ذرّي خالٍ من الأقفال لا يتجاوز السقف `max` أبدًا تحت تزاحم الخيوط.
#[derive(Debug)]
pub struct BoundedCounter {
    count: AtomicUsize,
    max: usize,
}

impl BoundedCounter {
    /// ينشئ عدّادًا جديدًا يبدأ من `0` ولا يتجاوز `max`.
    pub fn new(max: usize) -> Self {
        Self {
            count: AtomicUsize::new(0),
            max,
        }
    }

    /// يعيد القيمة الحالية للعدّاد بترتيب `Acquire`.
    pub fn current(&self) -> usize {
        self.count.load(Ordering::Acquire)
    }

    /// يعيد السقف الأعلى للعدّاد.
    pub fn max(&self) -> usize {
        self.max
    }

    /// يحاول زيادة العدّاد بمقدار `1` عبر حلقة `compare_exchange_weak`.
    ///
    /// - يعيد `Some(new_val)` إذا نجحت الزيادة دون تجاوز `self.max`.
    /// - يعيد `None` إذا كان العدّاد قد بلغ `self.max`.
    pub fn try_increment(&self) -> Option<usize> {
        let mut current = self.count.load(Ordering::Acquire);
        loop {
            if current >= self.max {
                return None;
            }
            match self.count.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(current + 1),
                Err(observed) => current = observed,
            }
        }
    }
}

struct OneShotInner<T> {
    data: UnsafeCell<Option<T>>,
    ready: AtomicBool,
}

// SAFETY: يمتلك `Sender` حق الكتابة الوحيدة داخل `data` قبل `ready.store(true, Release)`،
// ويمتلك `Receiver` حق القراءة/الأخذ الوحيد بعد `ready.load(Acquire) == true`.
// علاقة Release -> Acquire تمنع أي تداخل زمني بين الكتابة والقراءة، ولا يلزم سوى `T: Send`
// لأن الملكية تُنقل نقلًا حصريًا من خيط المُنتِج إلى خيط المستهلك.
unsafe impl<T: Send> Sync for OneShotInner<T> {}

/// طرف الإرسال الحصري لقناة النشر لمرة واحدة (يُستهلك بالقيمة عند `send`).
pub struct Sender<T> {
    inner: Arc<OneShotInner<T>>,
}

/// طرف الاستقبال الحصري لقناة النشر لمرة واحدة.
pub struct Receiver<T> {
    inner: Arc<OneShotInner<T>>,
}

/// ينشئ زوجًا `(Sender<T>, Receiver<T>)` لنشر قيمة غير ذرّية عبر `UnsafeCell` و `Release`/`Acquire`.
pub fn oneshot<T>() -> (Sender<T>, Receiver<T>) {
    let inner = Arc::new(OneShotInner {
        data: UnsafeCell::new(None),
        ready: AtomicBool::new(false),
    });
    (
        Sender {
            inner: Arc::clone(&inner),
        },
        Receiver { inner },
    )
}

impl<T> Sender<T> {
    /// يكتب القيمة غير الذرّية في `UnsafeCell` ثم ينشرها بترتيب `Ordering::Release`.
    pub fn send(self, value: T) {
        self.inner.data.with_mut(|ptr| {
            // SAFETY: يمتلك `Sender` وحده صلاحية الكتابة قبل ضبط `ready = true`،
            // و `send(self)` تستهلك `Sender` فتمنع الكتابة مرتين وقت الترجمة.
            unsafe {
                *ptr = Some(value);
            }
        });
        self.inner.ready.store(true, Ordering::Release);
    }
}

impl<T> Receiver<T> {
    /// يحاول استلام القيمة دون حجب إذا كانت قد نُشرت بالفعل.
    pub fn try_recv(&mut self) -> Option<T> {
        if !self.inner.ready.load(Ordering::Acquire) {
            return None;
        }
        self.inner.data.with_mut(|ptr| {
            // SAFETY: رؤية `ready == true` عبر `Acquire` تؤسس Happens-Before بعد `Release`
            // في `Sender::send`، و `&mut self` تضمن وصولًا حصريًا من طرف المستهلك.
            unsafe { (*ptr).take() }
        })
    }

    /// ينتظر نشر القيمة ثم ينقل ملكيتها إلى المستهلك.
    pub fn recv(mut self) -> T {
        loop {
            if let Some(value) = self.try_recv() {
                return value;
            }
            thread::yield_now();
        }
    }
}

#[cfg(all(test, not(loom)))]
mod std_tests {
    use super::*;

    #[test]
    fn bounded_counter_respects_cap_under_contention() {
        let counter = Arc::new(BoundedCounter::new(50));
        let mut handles = Vec::new();
        for _ in 0..4 {
            let c = Arc::clone(&counter);
            handles.push(thread::spawn(move || {
                let mut local = 0usize;
                while c.try_increment().is_some() {
                    local += 1;
                }
                local
            }));
        }

        let total: usize = handles.into_iter().map(|h| h.join().unwrap()).sum();
        assert_eq!(total, 50);
        assert_eq!(counter.current(), 50);
        assert_eq!(counter.max(), 50);
        assert_eq!(counter.try_increment(), None);
    }

    #[test]
    fn oneshot_publishes_non_atomic_payload_safely() {
        let (tx, rx) = oneshot::<String>();
        let producer = thread::spawn(move || {
            tx.send(String::from("published-via-release-acquire"));
        });
        let received = rx.recv();
        producer.join().unwrap();
        assert_eq!(received, "published-via-release-acquire");
    }
}

#[cfg(all(loom, test))]
mod loom_tests {
    use super::*;

    #[test]
    fn loom_bounded_counter_never_exceeds_cap() {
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
    fn loom_oneshot_release_acquire_publishes_payload() {
        loom::model(|| {
            let (tx, mut rx) = oneshot::<u64>();
            let producer = thread::spawn(move || {
                tx.send(0xCAFE_BABE);
            });

            if let Some(val) = rx.try_recv() {
                assert_eq!(val, 0xCAFE_BABE);
                producer.join().unwrap();
            } else {
                producer.join().unwrap();
                assert_eq!(rx.try_recv(), Some(0xCAFE_BABE));
            }
        });
    }

    /// يثبت أن استبدال `Release`/`Acquire` بـ `Relaxed` عند نشر ذاكرة داخل `UnsafeCell`
    /// يسبّب سباق بيانات يكشفه `loom` حتميًا حتى لو مرّ على x86-64 في اختبارات `std::thread`.
    #[test]
    #[should_panic]
    fn loom_relaxed_publication_bug_is_caught() {
        loom::model(|| {
            let data = Arc::new(UnsafeCell::new(0u64));
            let ready = Arc::new(AtomicBool::new(false));

            let d_prod = Arc::clone(&data);
            let r_prod = Arc::clone(&ready);
            let producer = thread::spawn(move || {
                d_prod.with_mut(|ptr| unsafe {
                    *ptr = 42;
                });
                // خطأ متعمَّد: Relaxed لا ينشئ علاقة Happens-Before للكتابة داخل UnsafeCell
                r_prod.store(true, Ordering::Relaxed);
            });

            if ready.load(Ordering::Relaxed) {
                let observed = data.with_mut(|ptr| unsafe { *ptr });
                assert_eq!(observed, 42);
            }

            producer.join().unwrap();
        });
    }
}
