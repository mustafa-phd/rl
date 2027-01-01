//! قناة نشر لمرة واحدة (`oneshot`) معزولة لحصر كتل `unsafe` داخل `OneShotInner<T>` فقط.

use std::mem::MaybeUninit;

use crate::sync::{Arc, AtomicU8, Ordering, UnsafeCell, thread};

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

pub(crate) struct OneShotInner<T> {
    data: UnsafeCell<MaybeUninit<T>>,
    state: AtomicU8,
}

impl<T> OneShotInner<T> {
    fn new() -> Self {
        Self {
            data: UnsafeCell::new(MaybeUninit::uninit()),
            state: AtomicU8::new(STATE_EMPTY),
        }
    }

    fn publish(&self, value: T) {
        self.data.with_mut(|ptr| {
            // SAFETY: يمتلك `Sender` وحده صلاحية الكتابة قبل ضبط `state = STATE_READY`،
            // و`Sender::send(self)` تستهلك `Sender` فتمنع الكتابة مرتين وقت الترجمة.
            unsafe {
                *ptr = MaybeUninit::new(value);
            }
        });
        self.state.store(STATE_READY, Ordering::Release);
    }

    fn close(&self) {
        self.state.store(STATE_CLOSED, Ordering::Release);
    }

    fn take_ready(&self) -> T {
        let value = self.data.with_mut(|ptr| {
            // SAFETY: رؤية `state == STATE_READY` عبر `Acquire` تؤسس Happens-Before
            // بعد `Release` في `OneShotInner::publish` فتضمن تهيئة `MaybeUninit<T>`،
            // واستهلاك `Receiver` بالقيمة يمنع أي قراءة متزامنة أو لاحقة.
            unsafe { (*ptr).assume_init_read() }
        });
        self.state.store(STATE_TAKEN, Ordering::Relaxed);
        value
    }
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
///
/// يستخدم `Option<Arc<OneShotInner<T>>>` للاستفادة من تحسين الفجوة (`niche optimization`)
/// في `Arc` بحيث يبقى الحجم مساويًا لحجم مؤشر واحد دون أي `ManuallyDrop` أو `unsafe`.
pub struct Sender<T> {
    inner: Option<Arc<OneShotInner<T>>>,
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
    let inner = Arc::new(OneShotInner::new());
    (
        Sender {
            inner: Some(Arc::clone(&inner)),
        },
        Receiver { inner },
    )
}

impl<T> Sender<T> {
    /// يكتب القيمة غير الذرّية في `UnsafeCell<MaybeUninit<T>>` ثم ينشرها بترتيب `Ordering::Release`.
    pub fn send(mut self, value: T) {
        if let Some(inner) = self.inner.take() {
            inner.publish(value);
            // `self.inner` أصبح `None` قبل إسقاط `inner`، لذا حتى لو ذعر `T::drop` داخل
            // `OneShotInner::drop` عند سقوط آخر مرجع `Arc`، سيكون `Sender::drop` بلا أثر.
            drop(inner);
        }
    }
}

impl<T> Drop for Sender<T> {
    fn drop(&mut self) {
        if let Some(inner) = self.inner.take() {
            inner.close();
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
            STATE_READY => Ok(self.inner.take_ready()),
            STATE_CLOSED => Err(TryRecvError::Closed),
            _ => Err(TryRecvError::Empty(self)),
        }
    }

    /// ينتظر نشر القيمة ثم ينقل ملكيتها إلى المستهلك، أو يعيد `Err(RecvError)` إذا أُسقط [`Sender`]
    /// دون إرسال قيمة.
    pub fn recv(self) -> Result<T, RecvError> {
        loop {
            match self.inner.state.load(Ordering::Acquire) {
                STATE_READY => return Ok(self.inner.take_ready()),
                STATE_CLOSED => return Err(RecvError),
                _ => thread::yield_now(),
            }
        }
    }
}
