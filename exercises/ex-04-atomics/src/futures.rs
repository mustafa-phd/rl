//! # درس 4.4: داخليات `Future`، `Pin<&mut Self>`، ومنفّذ استطلاع آمن
//!
//! - `SumFuture`: آلة حالات يدوية تطبّق `Future::poll` عبر `Pin<&mut Self>` وتجمع `n + (n-1) + ... + 1`.
//! - `poll_to_ready`: منفّذ استطلاع تعليمي بصفر `unsafe` يعتمد على `std::task::Waker::noop()`
//!   (أو `std::task::Wake`) وتثبيت `std::pin::pin!`.
//!
//! شغّل اختبارات هذه الوحدة:
//! ```text
//! cargo test --manifest-path exercises/Cargo.toml -p ex-04-atomics futures::
//! ```

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

/// `Future` يدوي يجمع الأرقام من `n` نزولًا إلى `1` بخطوة واحدة في كل استدعاء لـ `poll`.
pub struct SumFuture {
    n: u32,
    acc: u32,
}

impl SumFuture {
    /// أنشئ `SumFuture` جديدًا يبدأ من `n` بمراكم صفري.
    pub fn new(n: u32) -> Self {
        Self { n, acc: 0 }
    }

    /// العدد المتبقي من الخطوات قبل الجاهزية.
    pub fn remaining(&self) -> u32 {
        self.n
    }

    /// المجموع المتراكم حتى هذه اللحظة.
    pub fn acc(&self) -> u32 {
        self.acc
    }
}

impl Future for SumFuture {
    type Output = u32;

    /// تقدّم خطوة واحدة في كل استطلاع:
    ///
    /// - إذا كان `self.n == 0`: أعد `Poll::Ready(self.acc)`.
    /// - وإلا: أضف `self.n` إلى `self.acc`، أنقص `self.n` بمقدار 1، استدعِ
    ///   `cx.waker().wake_by_ref()` لإعلام المنفّذ، ثم أعد `Poll::Pending`.
    ///
    /// تلميح: `SumFuture` يطبّق `Unpin` تلقائيًا، لذا `let this = self.get_mut();` آمن تمامًا.
    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
        todo!("نفّذ خطوة poll واحدة مع Poll::Pending واستدعاء wake_by_ref حتى n == 0")
    }
}

/// شغّل `Future` جاهزًا محليًا حتى يُعيد `Poll::Ready` بصفر `unsafe` وبصفر تبعيات خارجية.
///
/// - أنشئ `Context::from_waker(std::task::Waker::noop())` (أو عبر `Arc` يطبّق `std::task::Wake`).
/// - ثبّت `_fut` على المكدس بـ `let mut fut = std::pin::pin!(fut);`.
/// - استطلع `fut.as_mut().poll(&mut cx)` داخل حلقة حتى تحصل على `Poll::Ready(val)`.
///
/// **حدّ تعليمي:** هذا المنفّذ بالاستطلاع النشط مخصّص لـ `Future` محلية في الاختبارات فقط،
/// وليس بديلًا عن مفاعل I/O الإنتاجي مثل Tokio.
pub fn poll_to_ready<F: Future>(_fut: F) -> F::Output {
    todo!("ثبّت الـ Future بـ std::pin::pin! واستطلعه بـ Waker::noop() حتى Poll::Ready")
}

/// آلة حالات `enum` من مرحلتين تحاكي تفكيك `rustc` لدالة `async fn` ذات نقطتَي `.await`:
///
/// 1. `Start { seed }`: يحسب `base = seed + 10` وينتقل إلى `AwaitingFirst { base }`
///    ثم يستدعي `cx.waker().wake_by_ref()` ويعيد `Poll::Pending`.
/// 2. `AwaitingFirst { base }`: يحسب `first = base * 2` وينتقل إلى `AwaitingSecond { base, first }`
///    ثم يستدعي `cx.waker().wake_by_ref()` ويعيد `Poll::Pending`.
/// 3. `AwaitingSecond { base, first }`: يحسب `base + first + 5` وينتقل إلى `Done`
///    ويعيد `Poll::Ready(result)`.
/// 4. `Done`: يُطلق `panic!("TwoStageStateMachine resumed after completion")`.
#[derive(Debug, PartialEq, Eq)]
pub enum TwoStageStateMachine {
    Start { seed: u32 },
    AwaitingFirst { base: u32 },
    AwaitingSecond { base: u32, first: u32 },
    Done,
}

impl TwoStageStateMachine {
    pub fn new(seed: u32) -> Self {
        Self::Start { seed }
    }
}

impl Future for TwoStageStateMachine {
    type Output = u32;

    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
        todo!(
            "نفّذ انتقالات Start -> AwaitingFirst -> AwaitingSecond -> Done مع wake_by_ref عند كل Pending"
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Wake, Waker};

    struct CountingWaker {
        wakes: AtomicUsize,
    }

    impl Wake for CountingWaker {
        fn wake(self: Arc<Self>) {
            self.wakes.fetch_add(1, Ordering::Relaxed);
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.wakes.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[test]
    fn sum_future_yields_pending_before_ready() {
        let mut fut = std::pin::pin!(SumFuture::new(3));
        let counting = Arc::new(CountingWaker {
            wakes: AtomicUsize::new(0),
        });
        let waker = Waker::from(Arc::clone(&counting));
        let mut cx = Context::from_waker(&waker);

        assert_eq!(fut.as_mut().poll(&mut cx), Poll::Pending);
        assert_eq!(fut.remaining(), 2);
        assert_eq!(fut.acc(), 3);
        assert_eq!(
            counting.wakes.load(Ordering::Relaxed),
            1,
            "يجب استدعاء wake_by_ref عند إعادة Poll::Pending"
        );

        assert_eq!(fut.as_mut().poll(&mut cx), Poll::Pending);
        assert_eq!(fut.remaining(), 1);
        assert_eq!(fut.acc(), 5);
        assert_eq!(
            counting.wakes.load(Ordering::Relaxed),
            2,
            "يجب أن يزداد عداد التنبيهات في كل استطلاع يعيد Poll::Pending"
        );

        assert_eq!(fut.as_mut().poll(&mut cx), Poll::Pending);
        assert_eq!(fut.remaining(), 0);
        assert_eq!(fut.acc(), 6);
        assert_eq!(
            counting.wakes.load(Ordering::Relaxed),
            3,
            "يجب أن يزداد عداد التنبيهات في كل استطلاع يعيد Poll::Pending"
        );

        assert_eq!(fut.as_mut().poll(&mut cx), Poll::Ready(6));
        assert_eq!(
            counting.wakes.load(Ordering::Relaxed),
            3,
            "لا ينبغي استدعاء المنبّه عند إعادة Poll::Ready"
        );
    }

    #[test]
    fn poll_to_ready_drives_custom_and_std_futures() {
        assert_eq!(poll_to_ready(SumFuture::new(0)), 0);
        assert_eq!(poll_to_ready(SumFuture::new(4)), 10);
        assert_eq!(poll_to_ready(async { 21 + 21 }), 42);
    }

    #[test]
    fn two_stage_state_machine_is_lazy_and_advances_across_two_suspensions() {
        let mut fut = std::pin::pin!(TwoStageStateMachine::new(5));
        assert_eq!(*fut, TwoStageStateMachine::Start { seed: 5 });

        let counting = Arc::new(CountingWaker {
            wakes: AtomicUsize::new(0),
        });
        let waker = Waker::from(Arc::clone(&counting));
        let mut cx = Context::from_waker(&waker);

        assert_eq!(fut.as_mut().poll(&mut cx), Poll::Pending);
        assert_eq!(*fut, TwoStageStateMachine::AwaitingFirst { base: 15 });
        assert_eq!(counting.wakes.load(Ordering::Relaxed), 1);

        assert_eq!(fut.as_mut().poll(&mut cx), Poll::Pending);
        assert_eq!(
            *fut,
            TwoStageStateMachine::AwaitingSecond {
                base: 15,
                first: 30
            }
        );
        assert_eq!(counting.wakes.load(Ordering::Relaxed), 2);

        assert_eq!(fut.as_mut().poll(&mut cx), Poll::Ready(50));
        assert_eq!(*fut, TwoStageStateMachine::Done);
        assert_eq!(counting.wakes.load(Ordering::Relaxed), 2);
    }
}
