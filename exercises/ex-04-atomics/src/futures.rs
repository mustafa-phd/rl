//! # درس 4.4: داخليات `Future`، `Pin<&mut Self>`، ومنفّذ استطلاع ومفاعل آمن
//!
//! - `SumFuture`: آلة حالات يدوية تطبّق `Future::poll` عبر `Pin<&mut Self>` وتجمع `n + (n-1) + ... + 1`.
//! - `poll_to_ready`: منفّذ استطلاع تعليمي بصفر `unsafe` يعتمد على `std::task::Waker::noop()` وتثبيت `std::pin::pin!`.
//! - `TwoStageStateMachine`: آلة حالات `enum` تحاكي تفكيك `rustc` مع عقد الذعر (`panic!`) بعد حالة `Done`.
//! - `block_on_reactor`: منفّذ مفاعل بصفر `unsafe` وبصفر دوران نشط يعتمد على `std::task::Wake` و `std::sync::mpsc`.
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

/// شغّل `Future` حتى `Poll::Ready` عبر منفّذ مفاعل بصفر `unsafe` وبصفر دوران نشط (`0% CPU` أثناء الانتظار).
///
/// لماذا يختلف عن `poll_to_ready`؟ الدوران النشط بـ `Waker::noop()` يستهلك نواة المعالج كاملةً
/// أثناء انتظار `Poll::Pending`، بينما ينام `block_on_reactor` على قناة `std::sync::mpsc` حتى يُوقظه
/// المفاعل عبر `Waker::wake()`.
///
/// خطوات التنفيذ المطلوبة:
/// 1. عرّف هيكل إشارة داخلي مثل `struct ReadySignal(std::sync::mpsc::Sender<()>)` يطبّق `std::task::Wake`
///    بحيث يرسل `()` في `wake` و `wake_by_ref`.
/// 2. أنشئ قناة `(tx, rx) = std::sync::mpsc::channel()`، وابنِ `Waker::from(Arc::new(ReadySignal(tx)))`
///    ثم `Context::from_waker(&waker)`.
/// 3. ثبّت `_fut` على المكدس عبر `let mut fut = std::pin::pin!(fut);`.
/// 4. في حلقة: استطلع `fut.as_mut().poll(&mut cx)`:
///    - عند `Poll::Ready(val)` أعد `val`.
///    - عند `Poll::Pending` انتظر إشارة الاستيقاظ عبر `rx.recv().expect("lost wakeup")`.
pub fn block_on_reactor<F: Future>(_fut: F) -> F::Output {
    todo!(
        "نفّذ std::task::Wake مع std::sync::mpsc وثبّت fut بـ std::pin::pin! وانتظر rx.recv() عند Poll::Pending"
    )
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

    #[test]
    #[should_panic(expected = "TwoStageStateMachine resumed after completion")]
    fn two_stage_state_machine_panics_when_polled_after_done() {
        let mut fut = std::pin::pin!(TwoStageStateMachine::new(5));
        let mut cx = Context::from_waker(Waker::noop());

        assert_eq!(fut.as_mut().poll(&mut cx), Poll::Pending);
        assert_eq!(fut.as_mut().poll(&mut cx), Poll::Pending);
        assert_eq!(fut.as_mut().poll(&mut cx), Poll::Ready(50));
        assert_eq!(*fut, TwoStageStateMachine::Done);

        // استطلاع جديد بعد الاكتمال يجب أن يطلق panic! بالرسالة الموثَّقة
        let _ = fut.as_mut().poll(&mut cx);
    }

    struct DelayedWakeState {
        completed: bool,
        waker: Option<Waker>,
    }

    struct DelayedWakeFuture {
        state: Arc<std::sync::Mutex<DelayedWakeState>>,
        polls: Arc<AtomicUsize>,
    }

    impl DelayedWakeFuture {
        fn new(delay: std::time::Duration, polls: Arc<AtomicUsize>) -> Self {
            let state = Arc::new(std::sync::Mutex::new(DelayedWakeState {
                completed: false,
                waker: None,
            }));
            let bg_state = Arc::clone(&state);
            std::thread::spawn(move || {
                std::thread::sleep(delay);
                let waker = {
                    let mut guard = bg_state.lock().expect("delayed wake state poisoned");
                    guard.completed = true;
                    guard.waker.take()
                };
                if let Some(waker) = waker {
                    waker.wake();
                }
            });
            Self { state, polls }
        }
    }

    impl Future for DelayedWakeFuture {
        type Output = &'static str;

        fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
            self.polls.fetch_add(1, Ordering::AcqRel);
            let mut guard = self.state.lock().expect("delayed wake state poisoned");
            if guard.completed {
                Poll::Ready("woken-by-reactor")
            } else {
                guard.waker = Some(cx.waker().clone());
                Poll::Pending
            }
        }
    }

    #[test]
    fn block_on_reactor_wakes_via_std_task_wake_without_busy_spin() {
        let polls = Arc::new(AtomicUsize::new(0));
        let fut = DelayedWakeFuture::new(std::time::Duration::from_millis(15), Arc::clone(&polls));

        assert_eq!(block_on_reactor(fut), "woken-by-reactor");
        let total_polls = polls.load(Ordering::Acquire);
        assert!(
            total_polls <= 2,
            "المنفّذ يجب أن ينام على mpsc حتى إشارة Wake بدل الدوران النشط (عدد الاستطلاعات: {total_polls})"
        );
        assert_eq!(block_on_reactor(TwoStageStateMachine::new(5)), 50);
    }

    #[test]
    fn delayed_wake_future_supports_reentrant_waker_without_deadlock() {
        struct InlineReEntrantWaker {
            future: Arc<std::sync::Mutex<DelayedWakeFuture>>,
            done_tx: std::sync::mpsc::Sender<&'static str>,
        }

        impl Wake for InlineReEntrantWaker {
            fn wake(self: Arc<Self>) {
                let waker = Waker::from(Arc::clone(&self));
                let mut cx = Context::from_waker(&waker);
                let mut fut = self.future.lock().expect("future lock poisoned");
                if let Poll::Ready(val) = Pin::new(&mut *fut).poll(&mut cx) {
                    let _ = self.done_tx.send(val);
                }
            }
        }

        let polls = Arc::new(AtomicUsize::new(0));
        let future = Arc::new(std::sync::Mutex::new(DelayedWakeFuture::new(
            std::time::Duration::from_millis(30),
            Arc::clone(&polls),
        )));
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let waker = Waker::from(Arc::new(InlineReEntrantWaker {
            future: Arc::clone(&future),
            done_tx,
        }));

        {
            let mut cx = Context::from_waker(&waker);
            let mut fut = future.lock().expect("future lock poisoned");
            assert_eq!(Pin::new(&mut *fut).poll(&mut cx), Poll::Pending);
        }

        let out = done_rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("re-entrant wake deadlocked: MutexGuard must be dropped before waker.wake()");
        assert_eq!(out, "woken-by-reactor");
        assert_eq!(polls.load(Ordering::Acquire), 2);
    }
}
