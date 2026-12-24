//! # مختبر المستوى 4 (درس 4.2): حلقات CAS، النشر عبر `UnsafeCell`، وفحص النماذج بـ `loom`
//!
//! توفّر هذه الحزمة المعزولة عن `tokio` تطبيقات عملية قابلة للتنفيذ والتحقق الشامل بـ `loom`:
//! 1. [`BoundedCounter`]: عدّاد خالٍ من الأقفال بحلقة `compare_exchange_weak` (`AcqRel`/`Acquire`).
//! 2. [`oneshot`]: قناة نشر لمرة واحدة لبيانات غير ذرّية عبر `UnsafeCell<MaybeUninit<T>>`
//!    و `AtomicU8` (`EMPTY` / `READY` / `CLOSED` / `TAKEN` بترتيب `Release`/`Acquire`) مع
//!    ملكية خطّية في [`Receiver::try_recv`] و [`Receiver::recv`]، و `ManuallyDrop<Arc<_>>`
//!    في [`Sender`] لإلغاء حقل `sent: bool`، وحدود `Send` و `Sync` السليمة.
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
    pub use loom::sync::Arc;
    #[cfg(all(loom, test))]
    pub use loom::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
    #[cfg(all(loom, test))]
    pub use loom::thread;

    #[cfg(not(all(loom, test)))]
    pub use std::sync::Arc;
    #[cfg(not(all(loom, test)))]
    pub use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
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

use crate::sync::{Arc, AtomicU8, AtomicUsize, Ordering, UnsafeCell, thread};
use std::mem::{ManuallyDrop, MaybeUninit};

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

const STATE_EMPTY: u8 = 0;
const STATE_READY: u8 = 1;
const STATE_CLOSED: u8 = 2;
const STATE_TAKEN: u8 = 3;

/// خطأ يُعاد من [`Receiver::recv`] عند إسقاط [`Sender`] دون استدعاء [`Sender::send`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecvError;

impl std::fmt::Display for RecvError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("oneshot sender dropped without sending a value")
    }
}

impl std::error::Error for RecvError {}

/// خطأ يُعاد من [`Receiver::try_recv`] مع الحفاظ على الملكية الخطّية لـ [`Receiver`].
///
/// - [`TryRecvError::Empty`]: لم تُنشر القيمة بعد، وتُعاد ملكية [`Receiver<T>`] للمستدعي لإعادة المحاولة أو استدعاء [`Receiver::recv`].
/// - [`TryRecvError::Closed`]: أُسقط [`Sender`] دون إرسال قيمة واستُهلك [`Receiver`].
pub enum TryRecvError<T> {
    /// القناة ما زالت فارغة؛ استعد [`Receiver<T>`] لإعادة الفحص أو الانتظار عبر [`Receiver::recv`].
    Empty(Receiver<T>),
    /// أُسقط [`Sender`] دون إرسال قيمة.
    Closed,
}

impl<T> std::fmt::Debug for TryRecvError<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Empty(rx) => f.debug_tuple("Empty").field(rx).finish(),
            Self::Closed => f.write_str("Closed"),
        }
    }
}

impl<T> std::fmt::Display for TryRecvError<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Empty(_) => f.write_str("oneshot channel is currently empty"),
            Self::Closed => f.write_str("oneshot sender dropped without sending a value"),
        }
    }
}

impl<T> std::error::Error for TryRecvError<T> {}

struct OneShotInner<T> {
    data: UnsafeCell<MaybeUninit<T>>,
    state: AtomicU8,
}

impl<T> Drop for OneShotInner<T> {
    fn drop(&mut self) {
        if self.state.load(Ordering::Relaxed) == STATE_READY {
            self.data.with_mut(|ptr| {
                // SAFETY: عند تشغيل `OneShotInner::drop` يمتلك هذا الخيط المرجع الأخير لـ `Arc`
                // بشكل حصري بعد تزامن `Release`/`Acquire` في `Arc::drop`، وحالة `STATE_READY`
                // تثبت أن `Sender::send` هيّأ `MaybeUninit<T>` ولم يستهلكه `Receiver` بعد،
                // لذا يجب إسقاط القيمة مرة واحدة فقط.
                unsafe {
                    (*ptr).assume_init_drop();
                }
            });
        }
    }
}

// SAFETY: يمتلك `Sender` حق الكتابة الوحيدة داخل `data` قبل `state.store(STATE_READY, Release)`،
// ويمتلك `Receiver` حق القراءة/الأخذ الوحيد بعد `state.load(Acquire) == STATE_READY`.
// علاقة Release -> Acquire تمنع أي تداخل زمني بين الكتابة والقراءة، ولا يلزم سوى `T: Send`
// لأن الملكية تُنقل نقلًا حصريًا من خيط المُنتِج إلى خيط المستهلك.
unsafe impl<T: Send> Sync for OneShotInner<T> {}

/// طرف الإرسال الحصري لقناة النشر لمرة واحدة (يُستهلك بالقيمة عند `send`).
pub struct Sender<T> {
    inner: ManuallyDrop<Arc<OneShotInner<T>>>,
}

/// طرف الاستقبال الحصري لقناة النشر لمرة واحدة (يُستهلك بالقيمة عند `try_recv` أو `recv`).
pub struct Receiver<T> {
    inner: Arc<OneShotInner<T>>,
}

impl<T> std::fmt::Debug for Receiver<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Receiver").finish_non_exhaustive()
    }
}

/// ينشئ زوجًا `(Sender<T>, Receiver<T>)` لنشر قيمة غير ذرّية عبر `UnsafeCell<MaybeUninit<T>>`
/// و `Release`/`Acquire`.
pub fn oneshot<T>() -> (Sender<T>, Receiver<T>) {
    let inner = Arc::new(OneShotInner {
        data: UnsafeCell::new(MaybeUninit::uninit()),
        state: AtomicU8::new(STATE_EMPTY),
    });
    (
        Sender {
            inner: ManuallyDrop::new(Arc::clone(&inner)),
        },
        Receiver { inner },
    )
}

impl<T> Sender<T> {
    /// يكتب القيمة غير الذرّية في `UnsafeCell<MaybeUninit<T>>` ثم ينشرها بترتيب `Ordering::Release`.
    pub fn send(mut self, value: T) {
        self.inner.data.with_mut(|ptr| {
            // SAFETY: يمتلك `Sender` وحده صلاحية الكتابة قبل ضبط `state = STATE_READY`،
            // و `send(self)` تستهلك `Sender` فتمنع الكتابة مرتين وقت الترجمة.
            unsafe {
                *ptr = MaybeUninit::new(value);
            }
        });
        self.inner.state.store(STATE_READY, Ordering::Release);
        // SAFETY: لم يُستخرج `self.inner` ولم يُسقط من قبل. ننقل ملكية الـ `Arc` عبر
        // `ManuallyDrop::take` ثم نُبطل `Sender::drop` فورًا عبر `std::mem::forget(self)` قبل
        // `drop(inner)`. هذا يضمن أمان التفريغ (unwind safety): حتى لو ذعر `T::drop` داخل
        // `OneShotInner::drop` عند سقوط آخر مرجع `Arc`، لن يُنفَّذ `Sender::drop` أبدًا ولن يحدث
        // استخدام بعد التحرير (UAF) أو إسقاط مزدوج (double-free) أو تسريب.
        let inner = unsafe { ManuallyDrop::take(&mut self.inner) };
        std::mem::forget(self);
        drop(inner);
    }
}

impl<T> Drop for Sender<T> {
    fn drop(&mut self) {
        self.inner.state.store(STATE_CLOSED, Ordering::Release);
        // SAFETY: لا يصل التنفيذ إلى `Sender::drop` إلا إذا لم تُستدعَ `Sender::send`،
        // لذا فإن `self.inner` ما زال مهيّأً ولم يُسقط من قبل ولن يُستخدم بعد هذا السطر.
        unsafe {
            ManuallyDrop::drop(&mut self.inner);
        }
    }
}

impl<T> Receiver<T> {
    /// يحاول استلام القيمة دون حجب مع استهلاك [`Receiver`] خطّيًا.
    ///
    /// - يعيد `Ok(value)` عند توفر القيمة ويستهلك `self` بحيث يصبح أي استدعاء لاحق خطأ ترجمة.
    /// - يعيد `Err(TryRecvError::Empty(self))` إذا لم تُنشر القيمة بعد لإعادة الملكية للمستدعي.
    /// - يعيد `Err(TryRecvError::Closed)` إذا أُسقط [`Sender`] دون إرسال قيمة.
    ///
    /// ```compile_fail,E0382
    /// use level_04_loom::oneshot;
    ///
    /// let (tx, rx) = oneshot::<u64>();
    /// tx.send(42);
    /// let _ = rx.try_recv();
    /// // خطأ ترجمة (E0382): استُهلك `rx` عند استدعاء `try_recv`
    /// let _ = rx.recv();
    /// ```
    pub fn try_recv(self) -> Result<T, TryRecvError<T>> {
        match self.inner.state.load(Ordering::Acquire) {
            STATE_READY => {
                let value = self.inner.data.with_mut(|ptr| {
                    // SAFETY: رؤية `state == STATE_READY` عبر `Acquire` تؤسس Happens-Before
                    // بعد `Release` في `Sender::send` فتضمن تهيئة `MaybeUninit<T>`،
                    // واستهلاك `self` بالقيمة يمنع أي قراءة متزامنة أو لاحقة.
                    unsafe { (*ptr).assume_init_read() }
                });
                self.inner.state.store(STATE_TAKEN, Ordering::Relaxed);
                Ok(value)
            }
            STATE_CLOSED => Err(TryRecvError::Closed),
            _ => Err(TryRecvError::Empty(self)),
        }
    }

    /// ينتظر نشر القيمة ثم ينقل ملكيتها إلى المستهلك، أو يعيد `Err(RecvError)` إذا أُسقط [`Sender`]
    /// دون إرسال قيمة.
    pub fn recv(self) -> Result<T, RecvError> {
        loop {
            match self.inner.state.load(Ordering::Acquire) {
                STATE_READY => {
                    let value = self.inner.data.with_mut(|ptr| {
                        // SAFETY: رؤية `state == STATE_READY` عبر `Acquire` تؤسس Happens-Before
                        // بعد `Release` في `Sender::send` فتضمن تهيئة `MaybeUninit<T>`،
                        // واستهلاك `self` بالقيمة يضمن استهلاكًا وحيدًا.
                        unsafe { (*ptr).assume_init_read() }
                    });
                    self.inner.state.store(STATE_TAKEN, Ordering::Relaxed);
                    return Ok(value);
                }
                STATE_CLOSED => return Err(RecvError),
                _ => thread::yield_now(),
            }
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
        let received = rx.recv().expect("sender sent a value");
        producer.join().unwrap();
        assert_eq!(received, "published-via-release-acquire");
    }

    #[test]
    fn oneshot_returns_err_when_sender_dropped_without_sending() {
        let (tx, rx) = oneshot::<String>();
        let producer = thread::spawn(move || {
            drop(tx);
        });
        assert_eq!(rx.recv(), Err(RecvError));
        producer.join().unwrap();
    }

    #[test]
    fn oneshot_try_recv_empty_returns_receiver_for_retry_and_recv() {
        let (tx, rx) = oneshot::<String>();
        let err = rx.try_recv().unwrap_err();
        assert_eq!(err.to_string(), "oneshot channel is currently empty");
        assert!(format!("{err:?}").contains("Empty"));
        let rx = match err {
            TryRecvError::Empty(rx) => rx,
            TryRecvError::Closed => panic!("sender is still alive"),
        };

        let producer = thread::spawn(move || {
            tx.send(String::from("retried-after-empty"));
        });
        assert_eq!(rx.recv().unwrap(), "retried-after-empty");
        producer.join().unwrap();
    }

    #[test]
    fn oneshot_try_recv_closed_and_ready_paths() {
        let (tx, rx) = oneshot::<u64>();
        tx.send(99);
        assert_eq!(rx.try_recv().unwrap(), 99);

        let (tx, rx) = oneshot::<u64>();
        drop(tx);
        let err = rx.try_recv().unwrap_err();
        assert!(matches!(err, TryRecvError::Closed));
        assert_eq!(
            err.to_string(),
            "oneshot sender dropped without sending a value"
        );
        let as_error: &dyn std::error::Error = &err;
        assert!(as_error.source().is_none());
    }

    #[test]
    fn oneshot_drop_soundness_counts_drops_exactly_once() {
        struct DropCounter(Arc<AtomicUsize>);
        impl Drop for DropCounter {
            fn drop(&mut self) {
                self.0.fetch_add(1, Ordering::AcqRel);
            }
        }

        // 1. Sender يرسل ثم يُسقط Receiver دون استلام: يجب إسقاط القيمة مرة واحدة عبر OneShotInner::drop.
        let drops = Arc::new(AtomicUsize::new(0));
        let (tx, rx) = oneshot::<DropCounter>();
        tx.send(DropCounter(Arc::clone(&drops)));
        assert_eq!(drops.load(Ordering::Acquire), 0);
        drop(rx);
        assert_eq!(drops.load(Ordering::Acquire), 1);

        // 2. Receiver يُسقط قبل send: يجب إسقاط القيمة مرة واحدة عند إنهاء Sender::send.
        let drops = Arc::new(AtomicUsize::new(0));
        let (tx, rx) = oneshot::<DropCounter>();
        drop(rx);
        tx.send(DropCounter(Arc::clone(&drops)));
        assert_eq!(drops.load(Ordering::Acquire), 1);

        // 3. استلام عبر recv: لا إسقاط مزدوج عند سقوط OneShotInner.
        let drops = Arc::new(AtomicUsize::new(0));
        let (tx, rx) = oneshot::<DropCounter>();
        tx.send(DropCounter(Arc::clone(&drops)));
        let received = rx.recv().expect("value was sent");
        assert_eq!(drops.load(Ordering::Acquire), 0);
        drop(received);
        assert_eq!(drops.load(Ordering::Acquire), 1);

        // 4. استلام عبر try_recv: لا إسقاط مزدوج عند سقوط OneShotInner.
        let drops = Arc::new(AtomicUsize::new(0));
        let (tx, rx) = oneshot::<DropCounter>();
        tx.send(DropCounter(Arc::clone(&drops)));
        let received = rx.try_recv().expect("value was sent");
        assert_eq!(drops.load(Ordering::Acquire), 0);
        drop(received);
        assert_eq!(drops.load(Ordering::Acquire), 1);

        // 5. إغلاق دون إرسال: لا محاولة لإسقاط ذاكرة غير مهيّأة.
        let (tx, rx) = oneshot::<DropCounter>();
        drop(tx);
        assert!(rx.recv().is_err());
    }

    #[test]
    fn oneshot_send_is_unwind_safe_when_payload_drop_panics_after_receiver_drop() {
        struct PanicOnDrop(Arc<AtomicUsize>);
        impl Drop for PanicOnDrop {
            fn drop(&mut self) {
                self.0.fetch_add(1, Ordering::AcqRel);
                panic!("intentional drop panic");
            }
        }

        let drops = Arc::new(AtomicUsize::new(0));
        let payload_drops = Arc::clone(&drops);
        let (tx, rx) = oneshot::<PanicOnDrop>();
        drop(rx);

        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            tx.send(PanicOnDrop(payload_drops));
        }));

        let err = result.expect_err("panic from T::drop must unwind cleanly");
        let msg = err.downcast_ref::<&str>().copied().unwrap_or_default();
        assert_eq!(msg, "intentional drop panic");
        assert_eq!(
            drops.load(Ordering::Acquire),
            1,
            "payload must be dropped exactly once without re-entering Sender::drop"
        );
    }

    #[test]
    fn oneshot_layout_eliminates_sent_flag_and_option_discriminant() {
        assert_eq!(
            std::mem::size_of::<Sender<u64>>(),
            std::mem::size_of::<Arc<()>>()
        );
        assert!(
            std::mem::size_of::<OneShotInner<u64>>()
                < std::mem::size_of::<UnsafeCell<Option<u64>>>() + std::mem::size_of::<AtomicU8>()
        );
    }
}

#[cfg(all(loom, test))]
mod loom_tests {
    use super::*;
    use crate::sync::AtomicBool;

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
            let (tx, rx) = oneshot::<u64>();
            let producer = thread::spawn(move || {
                tx.send(0xCAFE_BABE);
            });

            match rx.try_recv() {
                Ok(val) => {
                    assert_eq!(val, 0xCAFE_BABE);
                    producer.join().unwrap();
                }
                Err(TryRecvError::Empty(rx)) => {
                    producer.join().unwrap();
                    assert_eq!(rx.recv(), Ok(0xCAFE_BABE));
                }
                Err(TryRecvError::Closed) => panic!("sender sent a value"),
            }
        });
    }

    #[test]
    fn loom_oneshot_returns_err_when_sender_dropped() {
        loom::model(|| {
            let (tx, rx) = oneshot::<u64>();
            let producer = thread::spawn(move || {
                drop(tx);
            });

            assert_eq!(rx.recv(), Err(RecvError));
            producer.join().unwrap();
        });
    }

    #[test]
    fn loom_oneshot_try_recv_closed_when_sender_dropped() {
        loom::model(|| {
            let (tx, rx) = oneshot::<u64>();
            let producer = thread::spawn(move || {
                drop(tx);
            });

            match rx.try_recv() {
                Ok(_) => panic!("sender never sent a value"),
                Err(TryRecvError::Closed) => producer.join().unwrap(),
                Err(TryRecvError::Empty(rx)) => {
                    producer.join().unwrap();
                    assert!(matches!(rx.try_recv(), Err(TryRecvError::Closed)));
                }
            }
        });
    }

    #[test]
    fn loom_oneshot_drop_receiver_after_send_drops_payload_once() {
        struct DropCounter(Arc<AtomicUsize>);
        impl Drop for DropCounter {
            fn drop(&mut self) {
                self.0.fetch_add(1, Ordering::AcqRel);
            }
        }

        loom::model(|| {
            let drops = Arc::new(AtomicUsize::new(0));
            let producer_drops = Arc::clone(&drops);
            let (tx, rx) = oneshot::<DropCounter>();

            let producer = thread::spawn(move || {
                tx.send(DropCounter(producer_drops));
            });

            drop(rx);
            producer.join().unwrap();
            assert_eq!(drops.load(Ordering::Acquire), 1);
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
                d_prod.with_mut(|ptr| {
                    // SAFETY: `ptr` مؤشر صالح ومحاذٍ بمصدرية كتابة من `UnsafeCell::with_mut`؛
                    // هذا الاختبار (`#[should_panic]`) يُحدث عمدًا سباق بيانات بـ `Relaxed` ليلتقطه `loom`.
                    unsafe {
                        *ptr = 42;
                    }
                });
                // خطأ متعمَّد: Relaxed لا ينشئ علاقة Happens-Before للكتابة داخل UnsafeCell
                r_prod.store(true, Ordering::Relaxed);
            });

            if ready.load(Ordering::Relaxed) {
                let observed = data.with_mut(|ptr| {
                    // SAFETY: `ptr` مؤشر صالح ومحاذٍ بمصدرية صالحة من `UnsafeCell::with_mut`؛
                    // القراءة المتزامنة بلا `Acquire`/`Release` متعمَّدة داخل اختبار `#[should_panic]` لكشف سباق البيانات عبر `loom`.
                    unsafe { *ptr }
                });
                assert_eq!(observed, 42);
            }

            producer.join().unwrap();
        });
    }
}
