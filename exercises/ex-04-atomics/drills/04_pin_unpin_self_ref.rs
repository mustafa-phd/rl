//! تدريب 04 — استطلاع `Future` يحمل `!Unpin` عبر `Pin::new` (`E0277`: النوع ليس `Unpin`).
//!
//! المهمة: `PinnedCountdown` يحوي `PhantomPinned` فهو `!Unpin` ولا يقبل `Pin::new(&mut fut)`.
//! أصلح دالة `drive_pinned` لتثبيت الـ `Future` على المكدّس بأمان وصفر `unsafe` ثم استطلاعه حتى الجاهزية.

use std::future::Future;
use std::marker::PhantomPinned;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

struct PinnedCountdown {
    remaining: u32,
    _pin: PhantomPinned,
}

impl PinnedCountdown {
    fn new(remaining: u32) -> Self {
        Self {
            remaining,
            _pin: PhantomPinned,
        }
    }
}

impl Future for PinnedCountdown {
    type Output = u32;

    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
        if self.remaining == 0 {
            Poll::Ready(42)
        } else {
            // لا نعدّل الحقل هنا عمدًا لتظل الخلية خالية من unsafe؛ نكتفي بمسار Ready عند 0
            Poll::Pending
        }
    }
}

fn drive_pinned<F: Future>(mut fut: F) -> F::Output {
    let mut cx = Context::from_waker(Waker::noop());
    let mut pinned = Pin::new(&mut fut);
    loop {
        if let Poll::Ready(val) = pinned.as_mut().poll(&mut cx) {
            return val;
        }
    }
}

fn main() {
    assert_eq!(drive_pinned(PinnedCountdown::new(0)), 42);
}
