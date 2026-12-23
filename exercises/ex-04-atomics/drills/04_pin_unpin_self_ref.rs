//! تدريب 04 — استطلاع `Future` يحمل `!Unpin` عبر `Pin::new` (`E0277`: النوع ليس `Unpin`).
//!
//! المهمة: قد يحوي الـ `Future` المُمرَّر علامة `PhantomPinned` فهو `!Unpin` ولا يقبل
//! `Pin::new(&mut fut)`. أصلح دالة `drive_pinned` لتثبيت الـ `Future` على المكدّس بأمان
//! عبر `std::pin::pin!` وبصفر `unsafe` ثم استطلاعه حتى `Poll::Ready`.
#![crate_type = "lib"]

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

pub fn drive_pinned<F: Future>(mut fut: F) -> F::Output {
    let mut cx = Context::from_waker(Waker::noop());
    let mut pinned = Pin::new(&mut fut);
    loop {
        if let Poll::Ready(val) = pinned.as_mut().poll(&mut cx) {
            return val;
        }
    }
}
