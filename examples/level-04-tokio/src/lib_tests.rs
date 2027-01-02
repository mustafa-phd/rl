use super::*;
use tokio::sync::mpsc::error::TrySendError;

#[tokio::test]
async fn spawn_and_spawn_blocking_work_concurrently() {
    // إطلاق مهمتين متزامنتين والتحقق من تحقّق Send + 'static
    let t1 = tokio::spawn(async { 20 + 22 });
    let t2 = tokio::spawn(compute_sum_blocking(100));

    let (a, b) = tokio::join!(t1, t2);
    assert_eq!(a.unwrap(), 42);
    assert_eq!(b.unwrap().unwrap(), 5_050);
}

#[tokio::test]
async fn mutex_dropped_before_await_is_send() {
    let shared = Arc::new(Mutex::new(vec![10]));
    let fut = rl_test_utils::assert_send_future(append_without_holding_lock_across_await(
        Arc::clone(&shared),
        20,
    ));
    assert_eq!(fut.await, Ok(2));
    assert_eq!(*shared.lock().unwrap(), vec![10, 20]);
}

#[tokio::test]
async fn poisoned_mutex_append_fails_closed() {
    let shared = Arc::new(Mutex::new(vec![10]));
    let poisoned = Arc::clone(&shared);
    let _ = std::thread::spawn(move || {
        let _guard = poisoned.lock().unwrap();
        panic!("inject mutex poison");
    })
    .join();

    assert_eq!(
        append_without_holding_lock_across_await(shared, 20).await,
        Err(StoreError::StatePoisoned)
    );
}

#[tokio::test]
async fn bounded_mpsc_enforces_backpressure() {
    // قناة بسعة 2 تمنع التخصيص غير المحدود وتفرض الضغط العكسي فور امتلائها
    let (tx, mut rx) = mpsc::channel::<&str>(2);
    tx.try_send("req-1").unwrap();
    tx.try_send("req-2").unwrap();
    assert!(matches!(
        tx.try_send("req-3"),
        Err(TrySendError::Full("req-3"))
    ));

    // بمجرد استهلاك عنصر واحد تُتاح خانة جديدة فورًا
    assert_eq!(rx.recv().await, Some("req-1"));
    tx.send("req-3").await.unwrap();
    drop(tx);

    let mut remaining = Vec::new();
    while let Some(msg) = rx.recv().await {
        remaining.push(msg);
    }
    assert_eq!(remaining, vec!["req-2", "req-3"]);
}

#[tokio::test]
async fn mpsc_with_oneshot_request_response() {
    let (tx, handle) = spawn_request_worker(4);

    let mut answers = Vec::new();
    for payload in [3, 7, 21] {
        let (reply_tx, reply_rx) = oneshot::channel();
        tx.send(JobRequest {
            payload,
            reply: reply_tx,
        })
        .await
        .unwrap();
        answers.push(reply_rx.await.unwrap());
    }

    drop(tx); // إغلاق المرسل يُنهي العامل بنظافة
    assert_eq!(answers, vec![6, 14, 42]);
    assert_eq!(handle.await.unwrap(), 3);
}

#[tokio::test]
async fn select_with_cancellation_token_drains_cleanly() {
    let (tx, rx) = mpsc::channel::<String>(8);
    let cancel = CancellationToken::new();
    let worker = spawn_cancellable_worker(rx, cancel.child_token());

    tx.send("job-1".into()).await.unwrap();
    tx.send("job-2".into()).await.unwrap();

    cancel.cancel(); // إشارة الإيقاف الآمن
    let processed = worker.await.unwrap();
    assert_eq!(processed, vec!["job-1".to_string(), "job-2".to_string()]);
}

#[tokio::test]
async fn select_with_cancellation_token_exits_when_channel_closes() {
    let (tx, rx) = mpsc::channel::<String>(8);
    let cancel = CancellationToken::new();
    let worker = spawn_cancellable_worker(rx, cancel.child_token());

    tx.send("job-1".into()).await.unwrap();
    tx.send("job-2".into()).await.unwrap();
    drop(tx); // إغلاق المرسل دون استدعاء cancel.cancel() يجب أن يُفرّغ الرسائل ويُنهي العامل بنظافة

    let processed = tokio::time::timeout(Duration::from_secs(1), worker)
        .await
        .expect("worker must exit cleanly when channel closes without cancellation")
        .unwrap();
    assert_eq!(processed, vec!["job-1".to_string(), "job-2".to_string()]);
    assert!(!cancel.is_cancelled());
}

#[tokio::test]
async fn select_with_watch_channel_graceful_shutdown() {
    let (tx, rx) = mpsc::channel::<u32>(8);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let worker = spawn_watch_shutdown_worker(rx, shutdown_rx);

    tx.send(10).await.unwrap();
    tx.send(15).await.unwrap();
    shutdown_tx.send(true).unwrap();

    assert_eq!(worker.await.unwrap(), 25);
}

#[tokio::test]
async fn select_with_watch_channel_pre_signaled_drains_and_exits() {
    let (tx, rx) = mpsc::channel::<u32>(8);
    // القناة مُشعَرة مسبقًا بـ `true` مع بقاء المرسل حيًا (لا يُسقَط)
    let (_shutdown_tx, shutdown_rx) = watch::channel(true);

    tx.send(7).await.unwrap();
    tx.send(13).await.unwrap();

    let worker = spawn_watch_shutdown_worker(rx, shutdown_rx);
    let sum = tokio::time::timeout(Duration::from_secs(1), worker)
        .await
        .expect("worker must not hang when shutdown is pre-signaled")
        .unwrap();
    assert_eq!(sum, 20);
    drop(_shutdown_tx);
}

#[tokio::test(flavor = "current_thread")]
async fn graceful_shutdown_drains_all_5000_accepted_requests_and_rejects_new_ones() {
    const TOTAL_ACCEPTED: usize = 5_000;
    const RESERVED_IN_FLIGHT: usize = 32;

    let (tx, rx) = mpsc::channel::<String>(TOTAL_ACCEPTED);
    let cancel = CancellationToken::new();
    let worker = spawn_cancellable_worker(rx, cancel.child_token());

    // 1) قبول (5,000 - 32) طلبًا مباشرةً في القناة
    for i in 0..(TOTAL_ACCEPTED - RESERVED_IN_FLIGHT) {
        tx.try_send(format!("req-{i}"))
            .expect("pre-shutdown request must be accepted");
    }

    // 2) حجز 32 تصريح إرسال قبل إشارة الإيقاف (طلبات مقبولة قيد الكتابة)
    let mut in_flight_permits = Vec::with_capacity(RESERVED_IN_FLIGHT);
    for _ in 0..RESERVED_IN_FLIGHT {
        in_flight_permits.push(
            tx.reserve()
                .await
                .expect("permit before shutdown must be granted"),
        );
    }

    // 3) تفعيل إشارة الإيقاف الآمن وإتاحة الفرصة للعامل لإغلاق الاستقبال
    cancel.cancel();
    tokio::task::yield_now().await;

    // أي طلب جديد بعد إغلاق الاستقبال يجب أن يُرفَض فورًا
    assert!(
        tx.try_send("post-shutdown-rejected".into()).is_err(),
        "new requests must be rejected once graceful shutdown closes the receiver"
    );

    // 4) إتمام إرسال التصاريح المحجوزة قبل الإيقاف: مع `rx.close()` + `recv().await`
    // لا يجوز إسقاط أي طلب مقبول (خلافًا لـ `try_recv()` التي كانت تخرج مبكرًا)
    for (offset, permit) in in_flight_permits.into_iter().enumerate() {
        let idx = (TOTAL_ACCEPTED - RESERVED_IN_FLIGHT) + offset;
        permit.send(format!("req-{idx}"));
    }

    let processed = tokio::time::timeout(Duration::from_secs(2), worker)
        .await
        .expect("worker must finish draining cleanly")
        .unwrap();
    assert_eq!(
        processed.len(),
        TOTAL_ACCEPTED,
        "100% of accepted requests ({TOTAL_ACCEPTED}) must complete before shutdown returns"
    );
    assert_eq!(processed.first().map(String::as_str), Some("req-0"));
    assert_eq!(processed.last().map(String::as_str), Some("req-4999"));
}

#[tokio::test(flavor = "current_thread")]
async fn watch_shutdown_drains_all_5000_accepted_requests_and_rejects_new_ones() {
    const TOTAL_ACCEPTED: u32 = 5_000;
    const RESERVED_IN_FLIGHT: u32 = 16;

    let (tx, rx) = mpsc::channel::<u32>(TOTAL_ACCEPTED as usize);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let worker = spawn_watch_shutdown_worker(rx, shutdown_rx);

    for _ in 0..(TOTAL_ACCEPTED - RESERVED_IN_FLIGHT) {
        tx.try_send(1).expect("pre-shutdown item must be accepted");
    }
    let mut in_flight_permits = Vec::with_capacity(RESERVED_IN_FLIGHT as usize);
    for _ in 0..RESERVED_IN_FLIGHT {
        in_flight_permits.push(
            tx.reserve()
                .await
                .expect("permit before watch shutdown must be granted"),
        );
    }

    shutdown_tx.send(true).unwrap();
    tokio::task::yield_now().await;

    assert!(
        tx.try_send(999).is_err(),
        "watch shutdown must close receiver and reject new requests"
    );

    for permit in in_flight_permits {
        permit.send(1);
    }

    let total = tokio::time::timeout(Duration::from_secs(2), worker)
        .await
        .expect("watch worker must finish draining cleanly")
        .unwrap();
    assert_eq!(
        total, TOTAL_ACCEPTED,
        "100% of accepted items ({TOTAL_ACCEPTED}) must be summed before watch shutdown exits"
    );
}

#[tokio::test]
async fn select_timeout_races_oneshot_cleanly() {
    let (_tx, rx) = oneshot::channel::<u32>();
    let timed_out = recv_with_timeout(rx, Duration::from_millis(15)).await;
    assert_eq!(timed_out, None);

    let (tx, rx) = oneshot::channel::<u32>();
    tx.send(99).unwrap();
    let received = recv_with_timeout(rx, Duration::from_secs(1)).await;
    assert_eq!(received, Some(99));
}

#[tokio::test]
async fn broadcast_fanout_and_lagged_recovery() {
    // قناة بث بسعة 2: مستقبِلان سريعان يتسلّمان كل الرسائل ومستقبِل بطيء يتعافى من Lagged
    let (tx, mut fast_rx_a) = broadcast::channel::<u32>(2);
    let mut fast_rx_b = tx.subscribe();
    let slow_rx = tx.subscribe();

    let mut fast_a = Vec::new();
    let mut fast_b = Vec::new();
    for event in 1..=4 {
        tx.send(event).unwrap();
        fast_a.push(fast_rx_a.recv().await.unwrap());
        fast_b.push(fast_rx_b.recv().await.unwrap());
    }
    drop(tx); // إغلاق المرسل لإنهاء حلقة المستقبِل البطيء بنظافة

    assert_eq!(fast_a, vec![1, 2, 3, 4]);
    assert_eq!(fast_b, vec![1, 2, 3, 4]);
    assert!(matches!(
        fast_rx_a.recv().await,
        Err(broadcast::error::RecvError::Closed)
    ));

    let slow_report = collect_broadcast_with_lag_recovery(slow_rx).await;
    assert_eq!(
        slow_report,
        BroadcastReport {
            received: vec![3, 4],
            lagged: 2,
        }
    );
}

#[tokio::test]
async fn semaphore_acquire_owned_caps_active_concurrency() {
    // حاجز ثنائي حتمي (بلا sleep): يثبت تزامن مهمتين فعليًا دون تجاوز السقف (2) عبر 6 مهام
    let limit = const { NonZeroUsize::new(2).unwrap() };
    let barrier = Arc::new(tokio::sync::Barrier::new(limit.get()));

    let stats = run_with_semaphore_limit(0..6u32, limit, move |n| {
        let barrier = Arc::clone(&barrier);
        async move {
            barrier.wait().await;
            n * 2
        }
    })
    .await
    .expect("bounded run must succeed");

    assert_eq!(stats.results, vec![0, 2, 4, 6, 8, 10]);
    assert_eq!(stats.max_observed_concurrency, limit.get());
}

#[tokio::test]
async fn run_with_semaphore_limit_aborts_siblings_on_task_panic() {
    struct DropTracker(Arc<AtomicUsize>);
    impl Drop for DropTracker {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::AcqRel);
        }
    }

    let limit = const { NonZeroUsize::new(2).unwrap() };
    let sibling_entered = Arc::new(tokio::sync::Notify::new());
    let sibling_dropped = Arc::new(AtomicUsize::new(0));

    let err = run_with_semaphore_limit([0u32, 1u32], limit, {
        let sibling_entered = Arc::clone(&sibling_entered);
        let sibling_dropped = Arc::clone(&sibling_dropped);
        move |id| {
            let sibling_entered = Arc::clone(&sibling_entered);
            let sibling_dropped = Arc::clone(&sibling_dropped);
            async move {
                if id == 0 {
                    let _tracker = DropTracker(sibling_dropped);
                    sibling_entered.notify_one();
                    std::future::pending::<u32>().await
                } else {
                    sibling_entered.notified().await;
                    panic!("boom in sibling");
                }
            }
        }
    })
    .await
    .unwrap_err();

    assert_eq!(
        err,
        BoundedRunError::TaskPanicked {
            message: "boom in sibling".to_string(),
        }
    );
    assert_eq!(sibling_dropped.load(Ordering::Acquire), 1);
}

#[tokio::test]
async fn run_with_semaphore_limit_aborts_siblings_on_early_drop() {
    let limit = const { NonZeroUsize::new(2).unwrap() };
    let (started_tx, mut started_rx) = mpsc::channel::<()>(2);
    let (drop_tx, mut drop_rx) = mpsc::channel::<()>(2);
    let started_tx = Arc::new(started_tx);
    let drop_tx = Arc::new(drop_tx);

    struct DropSignal(Option<Arc<mpsc::Sender<()>>>);
    impl Drop for DropSignal {
        fn drop(&mut self) {
            if let Some(tx) = self.0.take() {
                let _ = tx.try_send(());
            }
        }
    }

    {
        let fut = run_with_semaphore_limit([0u32, 1u32], limit, move |_| {
            let started_tx = Arc::clone(&started_tx);
            let drop_tx = Arc::clone(&drop_tx);
            async move {
                let _signal = DropSignal(Some(drop_tx));
                let _ = started_tx.send(()).await;
                std::future::pending::<()>().await;
            }
        });
        tokio::pin!(fut);

        // استطلاع المستقبل حتى تبدأ المهمتان فعليًا، ثم إسقاطه مبكرًا
        tokio::select! {
            _ = &mut fut => panic!("pending tasks must not complete"),
            _ = async {
                started_rx.recv().await.unwrap();
                started_rx.recv().await.unwrap();
            } => {}
        }
    } // إسقاط fut هنا يُسقط JoinSet ويلغي المهمتين الشقيقتين تلقائيًا

    tokio::time::timeout(Duration::from_secs(1), async {
        drop_rx.recv().await.unwrap();
        drop_rx.recv().await.unwrap();
    })
    .await
    .expect("all sibling tasks must be aborted on early drop");
}

#[tokio::test]
async fn active_count_guard_decrements_on_panic_and_cancellation() {
    let active = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));

    // 1) حالة الذعر (panic): يجب أن يعيد الحارس العدّاد إلى 0 عند التفاف المكدس
    let active_panic = Arc::clone(&active);
    let peak_panic = Arc::clone(&peak);
    let panic_handle = tokio::spawn(async move {
        let _guard = ActiveCountGuard::enter(active_panic, &peak_panic);
        panic!("simulated task panic");
    });
    assert!(panic_handle.await.unwrap_err().is_panic());
    assert_eq!(active.load(Ordering::Acquire), 0);
    assert_eq!(peak.load(Ordering::Acquire), 1);

    // 2) حالة الإلغاء/الإسقاط (cancellation): إسقاط المستقبل قبل الاكتمال يجب أن ينقص العدّاد
    let active_cancel = Arc::clone(&active);
    let peak_cancel = Arc::clone(&peak);
    let (entered_tx, entered_rx) = oneshot::channel();
    let cancel_handle = tokio::spawn(async move {
        let _guard = ActiveCountGuard::enter(active_cancel, &peak_cancel);
        let _ = entered_tx.send(());
        std::future::pending::<()>().await;
    });
    entered_rx.await.unwrap();
    assert_eq!(active.load(Ordering::Acquire), 1);
    cancel_handle.abort();
    assert!(cancel_handle.await.unwrap_err().is_cancelled());
    assert_eq!(active.load(Ordering::Acquire), 0);
}
