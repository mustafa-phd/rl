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
}
