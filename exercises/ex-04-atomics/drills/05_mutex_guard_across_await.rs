//! تدريب 05 — الإمساك بـ `std::sync::MutexGuard` عبر نقطة `.await` (خطأ غير مرقّم: `future cannot be sent between threads safely` / `!Send`).
//!
//! المهمة: في أوقات التشغيل متعددة الخيوط (`Work-Stealing`) يجب أن يكون الـ `Future` محققًا لـ `Send`.
//! أصلح `record_and_yield` بحيث يُحرَّر `MutexGuard` قبل نقطة `.await` مع الحفاظ على النتيجة نفسها.

use std::future::Future;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

async fn record_and_yield(log: Arc<Mutex<Vec<u32>>>, item: u32) -> usize {
    let mut guard = log.lock().unwrap();
    guard.push(item);
    let len = guard.len();
    std::future::ready(()).await;
    drop(guard);
    len
}

fn assert_send<F: Future + Send>(fut: F) -> F {
    fut
}

fn main() {
    let log = Arc::new(Mutex::new(vec![1, 2]));
    let mut fut = std::pin::pin!(assert_send(record_and_yield(Arc::clone(&log), 3)));
    let mut cx = Context::from_waker(Waker::noop());
    let len = loop {
        if let Poll::Ready(val) = fut.as_mut().poll(&mut cx) {
            break val;
        }
    };
    assert_eq!(len, 3);
    assert_eq!(*log.lock().unwrap(), vec![1, 2, 3]);
}
