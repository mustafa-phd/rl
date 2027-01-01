use super::*;

#[test]
fn bounded_counter_respects_cap_under_contention() {
    let counter = Arc::new(BoundedCounter::new(50));
    let mut handles = Vec::new();
    for _ in 0..4 {
        let c = Arc::clone(&counter);
        handles.push(thread::spawn(move || {
            let mut local = 0usize;
            while c.try_increment().is_some() {
                local += 1;
            }
            local
        }));
    }

    let total: usize = handles.into_iter().map(|h| h.join().unwrap()).sum();
    assert_eq!(total, 50);
    assert_eq!(counter.current(), 50);
    assert_eq!(counter.max(), 50);
    assert_eq!(counter.try_increment(), None);
}

#[test]
fn oneshot_publishes_non_atomic_payload_safely() {
    let (tx, rx) = oneshot::<String>();
    let producer = thread::spawn(move || {
        tx.send(String::from("published-via-release-acquire"));
    });
    let received = rx.recv().expect("sender sent a value");
    producer.join().unwrap();
    assert_eq!(received, "published-via-release-acquire");
}

#[test]
fn oneshot_returns_err_when_sender_dropped_without_sending() {
    let (tx, rx) = oneshot::<String>();
    let producer = thread::spawn(move || {
        drop(tx);
    });
    assert_eq!(rx.recv(), Err(RecvError));
    producer.join().unwrap();
}

#[test]
fn oneshot_try_recv_empty_returns_receiver_for_retry_and_recv() {
    let (tx, rx) = oneshot::<String>();
    let err = rx.try_recv().unwrap_err();
    assert_eq!(err.to_string(), "oneshot channel is currently empty");
    assert!(format!("{err:?}").contains("Empty"));
    let rx = match err {
        TryRecvError::Empty(rx) => rx,
        TryRecvError::Closed => panic!("sender is still alive"),
    };

    let producer = thread::spawn(move || {
        tx.send(String::from("retried-after-empty"));
    });
    assert_eq!(rx.recv().unwrap(), "retried-after-empty");
    producer.join().unwrap();
}

#[test]
fn oneshot_try_recv_closed_and_ready_paths() {
    let (tx, rx) = oneshot::<u64>();
    tx.send(99);
    assert_eq!(rx.try_recv().unwrap(), 99);

    let (tx, rx) = oneshot::<u64>();
    drop(tx);
    let err = rx.try_recv().unwrap_err();
    assert!(matches!(err, TryRecvError::Closed));
    assert_eq!(
        err.to_string(),
        "oneshot sender dropped without sending a value"
    );
    let as_error: &dyn std::error::Error = &err;
    assert!(as_error.source().is_none());
}

#[test]
fn oneshot_drop_soundness_counts_drops_exactly_once() {
    struct DropCounter(Arc<AtomicUsize>);
    impl Drop for DropCounter {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::AcqRel);
        }
    }

    // 1. Sender يرسل ثم يُسقط Receiver دون استلام: يجب إسقاط القيمة مرة واحدة عبر OneShotInner::drop.
    let drops = Arc::new(AtomicUsize::new(0));
    let (tx, rx) = oneshot::<DropCounter>();
    tx.send(DropCounter(Arc::clone(&drops)));
    assert_eq!(drops.load(Ordering::Acquire), 0);
    drop(rx);
    assert_eq!(drops.load(Ordering::Acquire), 1);

    // 2. Receiver يُسقط قبل send: يجب إسقاط القيمة مرة واحدة عند إنهاء Sender::send.
    let drops = Arc::new(AtomicUsize::new(0));
    let (tx, rx) = oneshot::<DropCounter>();
    drop(rx);
    tx.send(DropCounter(Arc::clone(&drops)));
    assert_eq!(drops.load(Ordering::Acquire), 1);

    // 3. استلام عبر recv: لا إسقاط مزدوج عند سقوط OneShotInner.
    let drops = Arc::new(AtomicUsize::new(0));
    let (tx, rx) = oneshot::<DropCounter>();
    tx.send(DropCounter(Arc::clone(&drops)));
    let received = rx.recv().expect("value was sent");
    assert_eq!(drops.load(Ordering::Acquire), 0);
    drop(received);
    assert_eq!(drops.load(Ordering::Acquire), 1);

    // 4. استلام عبر try_recv: لا إسقاط مزدوج عند سقوط OneShotInner.
    let drops = Arc::new(AtomicUsize::new(0));
    let (tx, rx) = oneshot::<DropCounter>();
    tx.send(DropCounter(Arc::clone(&drops)));
    let received = rx.try_recv().expect("value was sent");
    assert_eq!(drops.load(Ordering::Acquire), 0);
    drop(received);
    assert_eq!(drops.load(Ordering::Acquire), 1);

    // 5. إغلاق دون إرسال: لا محاولة لإسقاط ذاكرة غير مهيّأة.
    let (tx, rx) = oneshot::<DropCounter>();
    drop(tx);
    assert!(rx.recv().is_err());
}

#[test]
fn oneshot_send_is_unwind_safe_when_payload_drop_panics_after_receiver_drop() {
    struct PanicOnDrop(Arc<AtomicUsize>);
    impl Drop for PanicOnDrop {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::AcqRel);
            panic!("intentional drop panic");
        }
    }

    let drops = Arc::new(AtomicUsize::new(0));
    let payload_drops = Arc::clone(&drops);
    let (tx, rx) = oneshot::<PanicOnDrop>();
    drop(rx);

    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        tx.send(PanicOnDrop(payload_drops));
    }));

    let err = result.expect_err("panic from T::drop must unwind cleanly");
    let msg = err.downcast_ref::<&str>().copied().unwrap_or_default();
    assert_eq!(msg, "intentional drop panic");
    assert_eq!(
        drops.load(Ordering::Acquire),
        1,
        "payload must be dropped exactly once without re-entering Sender::drop"
    );
}

#[test]
fn oneshot_layout_eliminates_sent_flag_and_option_discriminant() {
    assert_eq!(
        std::mem::size_of::<Sender<u64>>(),
        std::mem::size_of::<Arc<OneShotInner<u64>>>()
    );
    assert_eq!(
        std::mem::size_of::<Sender<u64>>(),
        std::mem::size_of::<Arc<()>>()
    );
    assert!(
        std::mem::size_of::<OneShotInner<u64>>()
            < std::mem::size_of::<UnsafeCell<Option<u64>>>() + std::mem::size_of::<AtomicU8>()
    );
}
