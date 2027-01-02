use super::*;
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc;

#[test]
fn two_phase_state_machine_is_lazy_and_transitions_cleanly() {
    let mut fut = std::pin::pin!(TwoPhaseStateMachine::new(5));
    assert!(matches!(&*fut, TwoPhaseStateMachine::Start { seed: 5 }));

    let mut cx = Context::from_waker(Waker::noop());
    assert_eq!(fut.as_mut().poll(&mut cx), Poll::Pending);
    assert!(matches!(
        &*fut,
        TwoPhaseStateMachine::AwaitingFirst {
            base: 15,
            first_ready: true
        }
    ));

    assert_eq!(fut.as_mut().poll(&mut cx), Poll::Pending);
    assert!(matches!(
        &*fut,
        TwoPhaseStateMachine::AwaitingSecond {
            base: 15,
            first: 30,
            second_ready: true
        }
    ));

    assert_eq!(fut.as_mut().poll(&mut cx), Poll::Ready(50));
    assert!(matches!(&*fut, TwoPhaseStateMachine::Done));
}

#[test]
fn mini_executor_and_timer_reactor_wake_without_busy_spin() {
    let out = block_on_reactor(TimerFuture::new(Duration::from_millis(10)));
    assert_eq!(out, Ok("woken-by-reactor"));
    assert_eq!(block_on_reactor(TwoPhaseStateMachine::new(5)), 50);
}

#[test]
fn poisoned_timer_future_fails_closed() {
    let timer = TimerFuture::new(Duration::from_secs(60));
    let shared = Arc::clone(&timer.shared);
    let _ = thread::spawn(move || {
        let _guard = shared.0.lock().unwrap();
        panic!("inject timer lock poison");
    })
    .join();

    assert_eq!(block_on_reactor(timer), Err(TimerError::StatePoisoned));
}

#[tokio::test]
async fn read_exact_in_select_loses_partial_bytes_on_cancellation() {
    // نُثبت حتميًا أن `read_exact` داخل `select!` يُفقد البايتات الجزئية عند إلغائه
    let (mut client, mut server) = tokio::io::duplex(64);
    let (interrupt_tx, mut interrupt_rx) = mpsc::channel::<()>(1);

    // يرسل العميل أول بايتين فقط من إطار طوله 4 بايت: "AB"
    client.write_all(b"AB").await.unwrap();

    let mut tmp = [0u8; 4];
    {
        // نستطلع read_exact في select! مقابل إشارة مقاطعة تُرسل بعد قراءة البايتين الجزئيتين
        let read_fut = server.read_exact(&mut tmp);
        tokio::pin!(read_fut);

        // نستطلع read_fut مرة واحدة ليستهلك "AB" من المقبس ثم يعلّق منتظرًا البايتين التاليتين
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(read_fut.as_mut().poll(&mut cx), Poll::Pending));

        // الآن يفوز فرع المقاطعة في select! فيُسقَط read_fut عند نهاية النطاق وتتبخّر "AB" إلى الأبد!
        interrupt_tx.send(()).await.unwrap();
        let cancelled = tokio::select! {
            biased;
            Some(()) = interrupt_rx.recv() => true,
            _ = &mut read_fut => false,
        };
        assert!(cancelled);
    }

    // يرسل العميل البايتين المتبقيتين "CD" ثم إطارًا ثانيًا "EFGH"
    client.write_all(b"CDEFGH").await.unwrap();
    let mut corrupted_frame = [0u8; 4];
    server.read_exact(&mut corrupted_frame).await.unwrap();
    // النتيجة تالفة: قرأنا "CDEF" بدل "ABCD" لأن "AB" ضاعت عند الإلغاء!
    assert_eq!(&corrupted_frame, b"CDEF");
}

#[tokio::test]
async fn read_buf_with_bytes_mut_survives_select_cancellation_without_data_loss() {
    // النمط الآمن للإلغاء: `BytesMut` خارج `select!` مع `read_buf` يحفظ كل بايت
    let (mut client, mut server) = tokio::io::duplex(64);
    let (interrupt_tx, mut interrupt_rx) = mpsc::channel::<()>(2);

    client.write_all(b"AB").await.unwrap();
    let mut buf = BytesMut::with_capacity(16);

    // الجولة 1: read_buf يقرأ "AB" ويحفظها في buf الخارجي
    let n = server.read_buf(&mut buf).await.unwrap();
    assert_eq!(n, 2);
    assert_eq!(&buf[..], b"AB");

    // الجولة 2: مقاطعة داخل select! تُلغي فرع read_buf دون فقدان "AB" المحفوظة في buf
    interrupt_tx.send(()).await.unwrap();
    let interrupted = tokio::select! {
        biased;
        Some(()) = interrupt_rx.recv() => true,
        _ = server.read_buf(&mut buf) => false,
    };
    assert!(interrupted);
    assert_eq!(&buf[..], b"AB");

    // الجولة 3: وصول "CD" ثم قراءة الإطار كاملًا "ABCD" دون أي انحراف
    client.write_all(b"CD").await.unwrap();
    let frame = read_frame_cancel_safe(&mut server, &mut buf, 4, Duration::from_secs(1))
        .await
        .unwrap()
        .expect("complete 4-byte frame");
    assert_eq!(frame.as_ref(), b"ABCD");
    assert!(buf.is_empty());
}

#[tokio::test]
async fn pinned_future_outside_select_loop_is_not_restarted() {
    // نتحقق أن تثبيت future عبر tokio::pin! خارج الحلقة يستكمله بدل إعادة إنشائه في كل دورة
    let (tx, mut rx) = mpsc::channel::<u32>(4);
    tx.send(1).await.unwrap();
    tx.send(2).await.unwrap();

    let shared_op = TwoPhaseStateMachine::new(5);
    tokio::pin!(shared_op);

    let mut messages = Vec::new();
    let result = loop {
        tokio::select! {
            Some(m) = rx.recv() => messages.push(m),
            res = &mut shared_op => break res,
        }
    };

    assert_eq!(result, 50);
    // مهما كان ترتيب الاختيار، اكتمل shared_op بنجاح دون إعادة ضبط من الصفر
    assert!(messages.len() <= 2);
}

#[tokio::test]
async fn tokio_mutex_guard_is_send_across_await() {
    let shared = Arc::new(TokioMutex::new(vec![1u32, 2]));
    let fut = rl_test_utils::assert_send_future(push_with_tokio_mutex_across_await(
        Arc::clone(&shared),
        3,
    ));
    assert_eq!(fut.await, 3);
    assert_eq!(*shared.lock().await, vec![1, 2, 3]);
}

#[test]
fn timer_future_supports_reentrant_waker_without_deadlock() {
    struct InlineReEntrantWaker {
        future: Arc<StdMutex<TimerFuture>>,
        done_tx: std_mpsc::Sender<&'static str>,
    }

    impl Wake for InlineReEntrantWaker {
        fn wake(self: Arc<Self>) {
            let waker = Waker::from(Arc::clone(&self));
            let mut cx = Context::from_waker(&waker);
            let mut fut = self.future.lock().expect("future lock poisoned");
            if let Poll::Ready(Ok(val)) = Pin::new(&mut *fut).poll(&mut cx) {
                let _ = self.done_tx.send(val);
            }
        }
    }

    let future = Arc::new(StdMutex::new(TimerFuture::new(Duration::from_millis(30))));
    let (done_tx, done_rx) = std_mpsc::channel();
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
        .recv_timeout(Duration::from_secs(2))
        .expect("re-entrant wake deadlocked: MutexGuard must be dropped before waker.wake()");
    assert_eq!(out, "woken-by-reactor");
}

#[test]
fn timer_future_early_drop_terminates_background_thread_immediately() {
    let (exit_tx, exit_rx) = std_mpsc::channel();
    let timer = TimerFuture::spawn_timer(Duration::from_secs(60), Some(exit_tx));
    drop(timer);

    exit_rx
        .recv_timeout(Duration::from_secs(1))
        .expect("background timer thread must exit immediately when TimerFuture is dropped");

    assert_timer_future_duration_max_exits_cleanly_on_drop();
}

fn assert_timer_future_duration_max_exits_cleanly_on_drop() {
    let (exit_tx, exit_rx) = std_mpsc::channel();
    let timer = TimerFuture::spawn_timer(Duration::MAX, Some(exit_tx));
    let shared = Arc::clone(&timer.shared);
    {
        let mut pinned = std::pin::pin!(timer);
        let mut cx = Context::from_waker(Waker::noop());
        assert_eq!(pinned.as_mut().poll(&mut cx), Poll::Pending);
        assert!(
            matches!(
                exit_rx.recv_timeout(Duration::from_millis(30)),
                Err(std_mpsc::RecvTimeoutError::Timeout)
            ),
            "Duration::MAX timer thread must remain parked without panicking before drop"
        );
    }

    exit_rx
        .recv_timeout(Duration::from_secs(1))
        .expect("Duration::MAX timer thread must exit immediately when TimerFuture is dropped");
    assert!(
        shared.0.lock().is_ok(),
        "TimerFuture state mutex must not be poisoned"
    );
}

#[test]
fn timer_future_poll_skips_redundant_waker_clones_with_will_wake() {
    let (exit_tx, exit_rx) = std_mpsc::channel();
    let timer = TimerFuture::spawn_timer(Duration::from_secs(60), Some(exit_tx));
    let shared = Arc::clone(&timer.shared);
    {
        let mut pinned = std::pin::pin!(timer);

        let (tx_a, _rx_a) = std_mpsc::sync_channel(1);
        let waker_a = Waker::from(Arc::new(ReadySignal(tx_a)));
        let mut cx_a = Context::from_waker(&waker_a);

        // أول استطلاع يُسجّل waker_a، والاستطلاعان التاليان بنفس Waker لا يعيدان الاستنساخ
        assert_eq!(pinned.as_mut().poll(&mut cx_a), Poll::Pending);
        assert_eq!(pinned.as_mut().poll(&mut cx_a), Poll::Pending);
        assert_eq!(pinned.as_mut().poll(&mut cx_a), Poll::Pending);
        assert_eq!(shared.0.lock().unwrap().waker_updates, 1);

        // عند تبديل الموقِظ (`Waker`) لمهمة/منفّذ آخر، يعيد `will_wake` القيمة `false` فيُحدَّث الموقِظ
        let (tx_b, _rx_b) = std_mpsc::sync_channel(1);
        let waker_b = Waker::from(Arc::new(ReadySignal(tx_b)));
        let mut cx_b = Context::from_waker(&waker_b);
        assert_eq!(pinned.as_mut().poll(&mut cx_b), Poll::Pending);
        assert_eq!(shared.0.lock().unwrap().waker_updates, 2);
    }

    exit_rx
        .recv_timeout(Duration::from_secs(1))
        .expect("timer thread must exit cleanly after drop");
}

#[tokio::test]
async fn std_mutex_local_binding_before_await_remains_send() {
    let shared = Arc::new(StdMutex::new(Some(42u32)));
    let fut = rl_test_utils::assert_send_future(async move {
        // نسخ القيمة في متغير محلي يُسقط std::sync::MutexGuard قبل if let وقبل .await
        let maybe_val = *shared.lock().expect("shared mutex poisoned");
        if let Some(val) = maybe_val {
            tokio::task::yield_now().await;
            val
        } else {
            0
        }
    });
    assert_eq!(fut.await, 42);
}

#[test]
fn block_on_reactor_coalesces_repeated_wakes_without_unbounded_growth_or_deadlock() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    // 1) تحقق مباشر من أن ReadySignal يدمج آلاف الإيقاظات المتتالية في خانة واحدة دون حجب أو نمو غير محدود
    let (tx, rx) = std_mpsc::sync_channel(1);
    let waker = Waker::from(Arc::new(ReadySignal(tx)));
    for _ in 0..10_000 {
        waker.wake_by_ref();
    }
    assert_eq!(rx.try_recv(), Ok(()));
    assert!(
        rx.try_recv().is_err(),
        "bounded ReadySignal must coalesce repeated wakes into a single queued notification"
    );

    // 2) تحقق من أن block_on_reactor يُكمل مهمة تتلقى عاصفة إيقاظات متكررة دون جمود
    struct BurstWakeFuture {
        ready: Arc<AtomicBool>,
        spawned: bool,
        polls: Arc<AtomicUsize>,
    }

    impl Future for BurstWakeFuture {
        type Output = usize;

        fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
            let poll_count = self.polls.fetch_add(1, Ordering::Relaxed) + 1;
            if self.ready.load(Ordering::Acquire) {
                return Poll::Ready(poll_count);
            }
            if !self.spawned {
                self.spawned = true;
                let ready = Arc::clone(&self.ready);
                let waker = cx.waker().clone();
                std::thread::spawn(move || {
                    for _ in 0..10_000 {
                        waker.wake_by_ref();
                    }
                    ready.store(true, Ordering::Release);
                    waker.wake();
                });
            }
            Poll::Pending
        }
    }

    let polls = Arc::new(AtomicUsize::new(0));
    let total_polls = block_on_reactor(BurstWakeFuture {
        ready: Arc::new(AtomicBool::new(false)),
        spawned: false,
        polls: Arc::clone(&polls),
    });
    assert!(total_polls >= 2);
}
