//! # درس 4.5: انضباط تحرير الأقفال عبر `.await`، شرط `Send`، وسلامة الإلغاء مع `Future` و `Pin`
//!
//! - في أوقات التشغيل متعددة الخيوط (`Work-Stealing` مثل Tokio)، يجب أن تكون المهمة `Send`
//!   حتى تُنقل بين الخيوط بعد أي نقطة `.await`. إمساك `std::sync::MutexGuard` عبر `.await`
//!   يكسر `Send` وقد يسبّب Deadlock فوريًا.
//! - عند إلغاء فرع داخل `select!` وإسقاط `Future` في منتصف القراءة (`Drop`)، يضمن فصل مخزن
//!   البايتات الجزئية خارج الـ `Future` (`CancelSafeFrameAccumulator` + `CancelSafeFrameFuture`)
//!   عدم ضياع أي بايت عند إنشاء `Future` جديد للاستئناف.
//!
//! شغّل اختبارات هذه الوحدة:
//! ```text
//! cargo test --manifest-path exercises/Cargo.toml -p ex-04-atomics async_locks::
//! ```

use std::collections::VecDeque;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

/// أضف `_value` إلى المتجه المحمي بـ `Mutex` وأعد الطول الجديد بعد نقطة `.await` دون كسر `Send`.
///
/// - اقفل `_data` داخل كتلة ضيّقة `{ ... }`، ادفع `_value`، خزّن الطول في متغير محلي `len`،
///   واترك `MutexGuard` يسقط **قبل** نقطة `.await`.
/// - بعدها نفّذ `std::future::ready(len).await` وأعد النتيجة.
///
/// لماذا؟ لأن `MutexGuard` ليس `Send`؛ بقاؤه حيًا عبر `.await` يمنع ترجمة `assert_send`.
pub async fn push_and_len_send(_data: Arc<Mutex<Vec<u32>>>, _value: u32) -> usize {
    todo!("حرّر MutexGuard داخل كتلة قصيرة قبل std::future::ready(len).await")
}

/// مجمّع إطارات آمن للإلغاء (`Cancel-Safe`) يحفظ البايتات الجزئية في مخزن خارجي
/// بدل فقدانها عند إسقاط `Future` قراءة في منتصف إطار داخل `select!`.
pub struct CancelSafeFrameAccumulator {
    buf: Vec<u8>,
    frame_len: usize,
}

impl CancelSafeFrameAccumulator {
    /// أنشئ مجمّعًا يقطع الإطارات بطول ثابت `frame_len` (يجب أن يكون `frame_len > 0`).
    pub fn new(frame_len: usize) -> Self {
        assert!(frame_len > 0, "frame_len must be greater than 0");
        Self {
            buf: Vec::with_capacity(frame_len),
            frame_len,
        }
    }

    /// أضف شريحة بايتات جزئية وصلت من قراءة ذرّية (`read_buf`).
    pub fn push_chunk(&mut self, _chunk: &[u8]) {
        todo!("ألحق البايتات الواردة في self.buf دون مسح البايتات الجزئية السابقة")
    }

    /// عدد البايتات الجزئية المخزّنة حاليًا بانتظار اكتمال الإطار.
    pub fn buffered_len(&self) -> usize {
        self.buf.len()
    }

    /// إن بلغ `self.buf.len() >= self.frame_len`، استخرج أول `frame_len` بايت وأبقِ الباقي
    /// للإطار التالي؛ وإلا أعد `None` دون تعديل المخزن.
    pub fn try_take_frame(&mut self) -> Option<Vec<u8>> {
        let _ = (&self.buf, self.frame_len);
        todo!("استخرج أول self.frame_len بايت باستخدام drain(..self.frame_len) إذا اكتمل الإطار")
    }
}

/// مصدر دفق حتمي في الذاكرة يسلّم دفعات بايتات جزئية لمحاكاة مقبس شبكي غير متزامن دون تبعيات خارجية.
#[derive(Debug, Default)]
pub struct ChunkedStream {
    chunks: VecDeque<Vec<u8>>,
}

impl ChunkedStream {
    /// أنشئ مصدر دفق جديدًا فارغًا.
    pub fn new() -> Self {
        Self::default()
    }

    /// أضف دفعة بايتات جديدة ستُقرأ عند الاستطلاع التالي.
    pub fn push_chunk(&mut self, chunk: &[u8]) {
        self.chunks.push_back(chunk.to_vec());
    }

    /// اسحب الدفعة التالية إن وُجدت (وإلا `None` بمعنى عدم توفر بايتات بعد -> `Poll::Pending`).
    pub fn next_chunk(&mut self) -> Option<Vec<u8>> {
        self.chunks.pop_front()
    }

    /// عدد الدفعات المتبقية في الدفق.
    pub fn remaining_chunks(&self) -> usize {
        self.chunks.len()
    }
}

/// `Future` لقراءة إطار كامل بشكل آمن للإلغاء (`Cancel-Safe`):
/// يحتفظ بالبايتات الجزئية داخل `CancelSafeFrameAccumulator` خارجي مستعار (`&'a mut`)
/// بدل تخزينها داخل الـ `Future` نفسه؛ فإذا أُسقط هذا الـ `Future` في منتصف الإطار (مثل فرع
/// خاسر في `tokio::select!`) تبقى جميع البايتات المقروءة محفوظةً لـ `Future` لاحق.
pub struct CancelSafeFrameFuture<'a> {
    stream: &'a mut ChunkedStream,
    acc: &'a mut CancelSafeFrameAccumulator,
}

impl<'a> CancelSafeFrameFuture<'a> {
    /// أنشئ `Future` قراءة إطار يربط مصدر الدفق بالمجمّع الخارجي.
    pub fn new(stream: &'a mut ChunkedStream, acc: &'a mut CancelSafeFrameAccumulator) -> Self {
        Self { stream, acc }
    }
}

impl Future for CancelSafeFrameFuture<'_> {
    type Output = Vec<u8>;

    /// استطلع الدفق حتى يكتمل إطار أو تنفد الدفعات المتاحة حاليًا:
    ///
    /// 1. استخدم `let this = self.get_mut();` (لأن `CancelSafeFrameFuture` يطبّق `Unpin`).
    /// 2. افحص أولًا `if let Some(frame) = this.acc.try_take_frame()` وأعد `Poll::Ready(frame)`
    ///    (فربما كانت البايتات المتبقية من استطلاع سابق تكفي لإطار كامل).
    /// 3. كرّر `while let Some(chunk) = this.stream.next_chunk()`:
    ///    - ادفع الدفعة إلى المجمّع الخارجي `this.acc.push_chunk(&chunk)`.
    ///    - إذا أعاد `this.acc.try_take_frame()` قيمة `Some(frame)` فأعد `Poll::Ready(frame)`.
    /// 4. إذا نفدت الدفعات قبل اكتمال الإطار، أعد `Poll::Pending` مع بقاء البايتات الجزئية آمنةً في `this.acc`.
    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
        let _ = (&self.stream, &self.acc);
        todo!(
            "افحص try_take_frame ثم اقرأ الدفعات من stream إلى acc الخارجي وأعد Poll::Ready عند اكتمال إطار وإلا Poll::Pending"
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::Future;
    use std::task::{Context, Poll, Waker};

    fn assert_send<F: Future + Send>(fut: F) -> F {
        fut
    }

    fn poll_once_or_until_ready<F: Future>(fut: F) -> F::Output {
        let mut cx = Context::from_waker(Waker::noop());
        let mut fut = std::pin::pin!(fut);
        loop {
            if let Poll::Ready(val) = fut.as_mut().poll(&mut cx) {
                return val;
            }
        }
    }

    #[test]
    fn push_and_len_send_releases_mutex_guard_before_await() {
        let data = Arc::new(Mutex::new(vec![10, 20]));
        let fut = assert_send(push_and_len_send(Arc::clone(&data), 99));
        let new_len = poll_once_or_until_ready(fut);

        assert_eq!(new_len, 3);
        assert_eq!(*data.lock().expect("mutex not poisoned"), vec![10, 20, 99]);
    }

    #[test]
    fn cancel_safe_frame_accumulator_preserves_partial_bytes_across_interruptions() {
        let mut acc = CancelSafeFrameAccumulator::new(4);

        // وصول بايتين فقط ثم مقاطعة/إلغاء قبل اكتمال الإطار
        acc.push_chunk(b"AB");
        assert_eq!(acc.buffered_len(), 2);
        assert_eq!(acc.try_take_frame(), None);

        // وصول بقية الإطار الأول + بداية الإطار الثاني
        acc.push_chunk(b"CDEF");
        assert_eq!(acc.try_take_frame(), Some(b"ABCD".to_vec()));
        assert_eq!(acc.buffered_len(), 2);
        assert_eq!(acc.try_take_frame(), None);

        // اكتمال الإطار الثاني
        acc.push_chunk(b"GH");
        assert_eq!(acc.try_take_frame(), Some(b"EFGH".to_vec()));
        assert_eq!(acc.buffered_len(), 0);
    }

    #[test]
    fn mid_flight_future_drop_preserves_partial_frame_bytes() {
        let mut stream = ChunkedStream::new();
        let mut acc = CancelSafeFrameAccumulator::new(4);
        let mut cx = Context::from_waker(Waker::noop());

        // وصول بايتين جزئيين فقط ("AB") ثم استطلاع Future مثبَّت بـ Pin وإسقاطه في منتصف الرحلة
        stream.push_chunk(b"AB");
        {
            let mut fut = std::pin::pin!(CancelSafeFrameFuture::new(&mut stream, &mut acc));
            assert_eq!(fut.as_mut().poll(&mut cx), Poll::Pending);
            // هنا يُسقط fut قبل اكتمال الإطار كما يحدث عند فوز فرع آخر في tokio::select!
        }

        // البايتات الجزئية ما زالت محفوظة في المجمّع الخارجي بعد إسقاط الـ Future
        assert_eq!(stream.remaining_chunks(), 0);
        assert_eq!(acc.buffered_len(), 2);

        // استئناف عبر Future جديد مثبَّت بـ Pin بعد وصول بقية الإطار الأول + بداية الإطار الثاني
        stream.push_chunk(b"CDEF");
        {
            let mut resumed_fut = std::pin::pin!(CancelSafeFrameFuture::new(&mut stream, &mut acc));
            assert_eq!(
                resumed_fut.as_mut().poll(&mut cx),
                Poll::Ready(b"ABCD".to_vec())
            );
        }
        assert_eq!(acc.buffered_len(), 2);

        // وصول بقية الإطار الثاني واستكماله بـ Future ثالث دون أي فقدان أو إزاحة
        stream.push_chunk(b"GH");
        let mut next_fut = std::pin::pin!(CancelSafeFrameFuture::new(&mut stream, &mut acc));
        assert_eq!(
            next_fut.as_mut().poll(&mut cx),
            Poll::Ready(b"EFGH".to_vec())
        );
        assert_eq!(acc.buffered_len(), 0);
    }
}
