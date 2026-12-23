//! تدريب 05 — الإمساك بـ `std::sync::MutexGuard` عبر نقطة `.await` (خطأ غير مرقّم: `future cannot be sent between threads safely` / `!Send`).
//!
//! المهمة: في أوقات التشغيل متعددة الخيوط (`Work-Stealing`) يجب أن يكون الـ `Future` محققًا لـ `Send`.
//! أصلح `record_and_yield` بحيث يُحرَّر `MutexGuard` قبل انتظار `yield_point.await` مع الحفاظ على
//! تسجيل العنصر وإرجاع الطول الجديد بعد نقطة التعليق.
#![crate_type = "lib"]

use std::future::Future;
use std::sync::{Arc, Mutex};

pub async fn record_and_yield<Y>(log: Arc<Mutex<Vec<u32>>>, item: u32, yield_point: Y) -> usize
where
    Y: Future<Output = ()> + Send,
{
    let mut guard = log.lock().unwrap();
    guard.push(item);
    let len = guard.len();
    yield_point.await;
    drop(guard);
    len
}

pub fn assert_send<F: Future + Send>(fut: F) -> F {
    fut
}

pub fn check_record_and_yield_is_send<Y>(
    log: Arc<Mutex<Vec<u32>>>,
    item: u32,
    yield_point: Y,
) -> impl Future<Output = usize> + Send
where
    Y: Future<Output = ()> + Send,
{
    assert_send(record_and_yield(log, item, yield_point))
}
