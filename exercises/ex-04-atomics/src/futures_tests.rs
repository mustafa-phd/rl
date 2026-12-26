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

struct WakerProbeFuture {
    ready: Arc<std::sync::atomic::AtomicBool>,
    polls: Arc<AtomicUsize>,
    waker_tx: Option<std::sync::mpsc::Sender<Waker>>,
}

impl WakerProbeFuture {
    fn new(
        ready: Arc<std::sync::atomic::AtomicBool>,
        polls: Arc<AtomicUsize>,
        waker_tx: std::sync::mpsc::Sender<Waker>,
    ) -> Self {
        Self {
            ready,
            polls,
            waker_tx: Some(waker_tx),
        }
    }
}

impl Future for WakerProbeFuture {
    type Output = &'static str;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        assert!(
            !cx.waker().will_wake(Waker::noop()),
            "يُمنع استخدام Waker::noop() داخل block_on_reactor؛ يجب بناء Waker حقيقي عبر std::task::Wake"
        );

        let poll_num = self.polls.fetch_add(1, Ordering::AcqRel) + 1;
        if self.ready.load(Ordering::Acquire) {
            Poll::Ready("woken-by-reactor")
        } else {
            assert_eq!(
                poll_num, 1,
                "تم استطلاع الـ Future مبكرًا قبل إشارة Waker::wake() (عدد الاستطلاعات: {poll_num}) — يُمنع الدوران النشط أو النوم الزمني"
            );
            if let Some(tx) = self.waker_tx.take() {
                let _ = tx.send(cx.waker().clone());
            }
            Poll::Pending
        }
    }
}

struct ImmediateSelfWakeFuture {
    woken: bool,
    polls: usize,
}

impl Future for ImmediateSelfWakeFuture {
    type Output = u32;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        assert!(
            !cx.waker().will_wake(Waker::noop()),
            "يُمنع استخدام Waker::noop() داخل block_on_reactor"
        );
        self.polls += 1;
        if self.woken {
            Poll::Ready(77)
        } else {
            self.woken = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }
}

fn run_with_timeout<T: Send + 'static>(
    timeout: std::time::Duration,
    context_msg: &'static str,
    f: impl FnOnce() -> T + Send + 'static,
) -> T {
    let (tx, rx) = std::sync::mpsc::channel();
    let handle = std::thread::spawn(move || {
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
        let _ = tx.send(result);
    });

    match rx.recv_timeout(timeout) {
        Ok(Ok(val)) => {
            let _ = handle.join();
            val
        }
        Ok(Err(payload)) => std::panic::resume_unwind(payload),
        Err(_) => panic!("{context_msg}"),
    }
}

#[test]
fn block_on_reactor_wakes_via_std_task_wake_without_busy_spin() {
    use std::sync::atomic::AtomicBool;
    use std::time::Duration;

    // 1) الإيقاظ المتأخر المقفل ببوابة تزامن (يرفض Waker::noop() والاستطلاع المبكر)
    let delayed_ready = Arc::new(AtomicBool::new(false));
    let delayed_polls = Arc::new(AtomicUsize::new(0));
    let (waker_tx, waker_rx) = std::sync::mpsc::channel();
    let probe = WakerProbeFuture::new(
        Arc::clone(&delayed_ready),
        Arc::clone(&delayed_polls),
        waker_tx,
    );

    let bg_ready = Arc::clone(&delayed_ready);
    let waker_thread = std::thread::spawn(move || {
        let waker = waker_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("لم يُسجَّل Waker أثناء الاستطلاع الأول");
        std::thread::sleep(Duration::from_millis(25));
        bg_ready.store(true, Ordering::Release);
        waker.wake();
    });

    let delayed_out = run_with_timeout(
        Duration::from_secs(2),
        "علّق block_on_reactor ولم يستيقظ بعد استدعاء Waker::wake()",
        move || block_on_reactor(probe),
    );
    waker_thread.join().expect("waker thread panicked");
    assert_eq!(delayed_out, "woken-by-reactor");
    assert_eq!(
        delayed_polls.load(Ordering::Acquire),
        2,
        "يجب أن يُستطلع الـ Future مرتين بالضبط (قبل الإيقاظ وبعده)"
    );

    // 2) الإيقاظ الذاتي الفوري داخل poll قبل إعادة Poll::Pending (حماية Lost Wakeup)
    let self_wake_out = run_with_timeout(
        Duration::from_secs(2),
        "فقد block_on_reactor إشارة الإيقاظ الذاتي الفوري (Lost Wakeup)",
        || {
            block_on_reactor(ImmediateSelfWakeFuture {
                woken: false,
                polls: 0,
            })
        },
    );
    assert_eq!(self_wake_out, 77);

    // 3) الإيقاظ المكرر (wake_by_ref مرتين ثم wake) دون جمود أو استطلاع زائد
    let dup_ready = Arc::new(AtomicBool::new(false));
    let dup_polls = Arc::new(AtomicUsize::new(0));
    let (dup_tx, dup_rx) = std::sync::mpsc::channel();
    let dup_probe = WakerProbeFuture::new(Arc::clone(&dup_ready), Arc::clone(&dup_polls), dup_tx);

    let dup_bg_ready = Arc::clone(&dup_ready);
    let dup_thread = std::thread::spawn(move || {
        let waker = dup_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("لم يُسجَّل Waker في اختبار الإيقاظ المكرر");
        std::thread::sleep(Duration::from_millis(10));
        dup_bg_ready.store(true, Ordering::Release);
        waker.wake_by_ref();
        waker.wake_by_ref();
        waker.wake();
    });

    let dup_out = run_with_timeout(
        Duration::from_secs(2),
        "تعطّل block_on_reactor عند استقبال إيقاظات مكررة (Duplicate Wake)",
        move || block_on_reactor(dup_probe),
    );
    dup_thread.join().expect("duplicate waker thread panicked");
    assert_eq!(dup_out, "woken-by-reactor");
    assert_eq!(dup_polls.load(Ordering::Acquire), 2);

    // 4) تشغيل آلة الحالات من مرحلتين عبر Reactor
    assert_eq!(block_on_reactor(TwoStageStateMachine::new(5)), 50);
}
