//! # درس 4.5: انضباط تحرير الأقفال عبر `.await` وشرط `Send`
//!
//! في أوقات التشغيل متعددة الخيوط (`Work-Stealing` مثل Tokio)، يجب أن تكون المهمة `Send`
//! حتى تُنقل بين الخيوط بعد أي نقطة `.await`. إمساك `std::sync::MutexGuard` عبر `.await`
//! يكسر `Send` وقد يسبّب Deadlock فوريًا.
//!
//! شغّل اختبارات هذه الوحدة:
//! ```text
//! cargo test --manifest-path exercises/Cargo.toml -p ex-04-atomics async_locks::
//! ```

use std::sync::{Arc, Mutex};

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
}
