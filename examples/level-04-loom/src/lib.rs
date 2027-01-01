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
#[forbid(unsafe_code)]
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
#[non_exhaustive]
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
        // SAFETY: لم يُستخرج `self.inner` ولم يُسقط من قبل. ننقل ملكية المؤشر المشترك (`Arc`) عبر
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
mod std_tests;

#[cfg(all(loom, test))]
mod loom_tests;
