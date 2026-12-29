use super::*;
use crate::protocol::{Frame, FrameKind};

fn spawn_submit_raw<const N: usize>(
    service: &CapstoneService<N>,
    wire: Vec<u8>,
) -> JoinHandle<Result<(), ServiceError>> {
    let waiter_handle = service.handle();
    tokio::spawn(async move { waiter_handle.submit_raw(&wire).await })
}

#[cfg(test)]
#[tokio::test]
async fn worker_panic_closes_queue_and_wakes_waiters_immediately() {
    let mk = |seq: u32| {
        Frame::new(FrameKind::Command, seq, vec![seq as u8])
            .unwrap()
            .encode()
    };

    // 1) سياسة RejectWhenFull: لا تقبل إطارات جديدة في طابور عامل منهار
    let service_reject = CapstoneService::<2>::spawn(
        ServiceConfig {
            backpressure: BackpressurePolicy::RejectWhenFull,
        },
        |frame| async move {
            if frame.seq() == 1 {
                panic!("simulated worker panic under RejectWhenFull");
            }
        },
    );
    let handle_reject = service_reject.handle();
    handle_reject.submit_raw(&mk(1)).await.unwrap();

    // الانتظار الحتمي حتى انتهاء فكّ مكدس العامل وتنفيذ WorkerExitGuard::drop
    while !service_reject
        .worker
        .as_ref()
        .is_some_and(JoinHandle::is_finished)
    {
        tokio::task::yield_now().await;
    }

    assert_eq!(
        handle_reject.submit_raw(&mk(2)).await,
        Err(ServiceError::WorkerExited)
    );
    assert_eq!(
        service_reject.shutdown().await,
        Err(ServiceError::WorkerExited)
    );

    // 2) سياسة WaitWithTimeout: توقظ المنتِج المنتظر فورًا بدل التعليق حتى انقضاء المهلة الطويلة
    let worker_started = Arc::new(Notify::new());
    let trigger_panic = Arc::new(Notify::new());
    let started_clone = Arc::clone(&worker_started);
    let panic_clone = Arc::clone(&trigger_panic);

    let service_wait = CapstoneService::<1>::spawn(
        ServiceConfig {
            backpressure: BackpressurePolicy::WaitWithTimeout(Duration::from_secs(5)),
        },
        move |frame| {
            let started = Arc::clone(&started_clone);
            let trigger = Arc::clone(&panic_clone);
            async move {
                if frame.seq() == 1 {
                    started.notify_one();
                    trigger.notified().await;
                    panic!("simulated worker panic under WaitWithTimeout");
                }
            }
        },
    );
    let handle_wait = service_wait.handle();

    // الإطار 1 يتوقف داخل العامل، والإطار 2 يملأ الطابور ذي السعة 1
    handle_wait.submit_raw(&mk(1)).await.unwrap();
    worker_started.notified().await;
    handle_wait.submit_raw(&mk(2)).await.unwrap();

    // الإطار 3 يدخل في انتظار WaitWithTimeout (مهلة 5 ثوانٍ)
    let blocked_submit = spawn_submit_raw(&service_wait, mk(3));
    tokio::time::sleep(Duration::from_millis(10)).await;

    // إطلاق انهيار العامل -> يجب أن يستيقظ المنتظر فورًا بخطأ WorkerExited قبل انقضاء المهلة
    trigger_panic.notify_one();
    let waiter_res = tokio::time::timeout(Duration::from_millis(500), blocked_submit)
        .await
        .expect("WaitWithTimeout waiter must wake immediately on worker panic")
        .expect("waiter task should not panic");
    assert_eq!(waiter_res, Err(ServiceError::WorkerExited));

    // أي إرسال لاحق يُرفض فورًا كذلك
    assert_eq!(
        handle_wait.submit_raw(&mk(4)).await,
        Err(ServiceError::WorkerExited)
    );
    assert_eq!(
        service_wait.shutdown().await,
        Err(ServiceError::WorkerExited)
    );
}

#[cfg(test)]
#[tokio::test]
async fn malformed_submit_after_worker_panic_returns_worker_exited_without_mutating_metrics() {
    let service = CapstoneService::<2>::spawn(ServiceConfig::default(), |frame| async move {
        if frame.seq() == 1 {
            panic!("simulated worker panic before malformed submit");
        }
    });
    let handle = service.handle();

    let trigger = Frame::new(FrameKind::Command, 1, vec![0xAA])
        .unwrap()
        .encode();
    handle.submit_raw(&trigger).await.unwrap();

    while !service.worker.as_ref().is_some_and(JoinHandle::is_finished) {
        tokio::task::yield_now().await;
    }

    let before = handle.snapshot();
    assert_eq!(before.frames_rejected_protocol, 0);

    // إرسال إطار تالف بعد انهيار العامل يجب أن يعيد WorkerExited دون تعديل العدادات
    assert_eq!(
        handle.submit_raw(b"bad").await,
        Err(ServiceError::WorkerExited)
    );
    assert_eq!(handle.snapshot(), before);
    assert_eq!(service.shutdown().await, Err(ServiceError::WorkerExited));
}

#[cfg(test)]
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn snapshot_and_malformed_rejection_are_lock_free_while_queue_mutex_is_held() {
    let service = CapstoneService::<2>::spawn(ServiceConfig::default(), |_frame| async {});
    let handle = service.handle();

    // احتجاز قفل الطابور صراحةً لإثبات أن snapshot ورفض الإطارات التالفة لا تلمس القفل
    {
        let _held_queue_guard = service.shared.lock_queue();
        let snap_before = handle.snapshot();
        assert_eq!(snap_before.frames_rejected_protocol, 0);

        let err = handle.submit_raw(b"bad").await.unwrap_err();
        assert!(matches!(
            err,
            ServiceError::Protocol(ProtocolError::TruncatedHeader { .. })
        ));

        let snap_after = handle.snapshot();
        assert_eq!(snap_after.frames_rejected_protocol, 1);
    }

    let report = service.shutdown().await.unwrap();
    assert_eq!(report.frames_rejected_protocol, 1);
    assert_eq!(report.frames_accepted, 0);
    assert_eq!(report.frames_processed, 0);
}

#[cfg(test)]
#[tokio::test]
async fn queued_len_is_lock_free_while_queue_mutex_is_held() {
    let worker_started = Arc::new(Notify::new());
    let worker_release = Arc::new(Notify::new());
    let started_clone = Arc::clone(&worker_started);
    let release_clone = Arc::clone(&worker_release);

    let service = CapstoneService::<2>::spawn(ServiceConfig::default(), move |frame| {
        let started = Arc::clone(&started_clone);
        let release = Arc::clone(&release_clone);
        async move {
            if frame.seq() == 1 {
                started.notify_one();
                release.notified().await;
            }
        }
    });
    let handle = service.handle();

    let mk = |seq: u32| {
        Frame::new(FrameKind::Telemetry, seq, vec![seq as u8])
            .unwrap()
            .encode()
    };

    handle.submit_raw(&mk(1)).await.unwrap();
    worker_started.notified().await;
    handle.submit_raw(&mk(2)).await.unwrap();

    // احتجاز قفل الطابور صراحةً لإثبات أن queued_len ذرّية خالية من القفل ولا تسبب جمودًا
    {
        let guard = service.shared.lock_queue();
        assert_eq!(guard.len(), 1);
        assert_eq!(handle.queued_len(), 1);
    }

    worker_release.notify_one();
    let report = service.shutdown().await.unwrap();
    assert_eq!(report.frames_accepted, 2);
    assert_eq!(report.frames_processed, 2);
    assert_eq!(handle.queued_len(), 0);
}

#[cfg(test)]
fn mk_lazy_wire(seq: u32) -> Vec<u8> {
    Frame::new(FrameKind::Command, seq, vec![seq as u8; 64])
        .unwrap()
        .encode()
}

#[tokio::test]
async fn lazy_enqueue_skips_frame_allocation_on_reject_when_full() {
    let mk_wire = mk_lazy_wire;

    // 1) RejectWhenFull: لا يُستدعى المُغلق عند الامتلاء
    {
        let worker_started = Arc::new(Notify::new());
        let worker_release = Arc::new(Notify::new());
        let started_clone = Arc::clone(&worker_started);
        let release_clone = Arc::clone(&worker_release);

        let service = CapstoneService::<1>::spawn(
            ServiceConfig {
                backpressure: BackpressurePolicy::RejectWhenFull,
            },
            move |frame| {
                let started = Arc::clone(&started_clone);
                let release = Arc::clone(&release_clone);
                async move {
                    if frame.seq() == 1 {
                        started.notify_one();
                        release.notified().await;
                    }
                }
            },
        );
        let handle = service.handle();

        handle.submit_raw(&mk_wire(1)).await.unwrap();
        worker_started.notified().await;
        handle.submit_raw(&mk_wire(2)).await.unwrap();
        assert_eq!(handle.queued_len(), 1);

        let wire3 = mk_wire(3);
        let frame_ref3 = decode_exact(&wire3).unwrap();
        let allocations = Arc::new(AtomicUsize::new(0));
        let alloc_clone = Arc::clone(&allocations);
        let res = handle
            .enqueue_with(move |slot| {
                alloc_clone.fetch_add(1, Ordering::Relaxed);
                slot.write_from(frame_ref3);
            })
            .await;
        assert_eq!(res, Err(ServiceError::BackpressureFull));
        assert_eq!(allocations.load(Ordering::Relaxed), 0);

        worker_release.notify_one();
        let report = service.shutdown().await.unwrap();
        assert_eq!(report.frames_accepted, 2);
        assert_eq!(report.frames_processed, 2);
        assert_eq!(report.frames_rejected_backpressure, 1);
        assert_eq!(handle.queued_len(), 0);
    }
}

#[tokio::test]
async fn lazy_enqueue_skips_frame_allocation_on_timeout_and_close() {
    let mk_wire = mk_lazy_wire;

    // 2) WaitWithTimeout: لا يُستدعى المُغلق عند انتهاء المهلة أو الإغلاق، ويُستدعى مرة واحدة عند توفر خانة
    {
        let worker_started = Arc::new(Notify::new());
        let worker_release = Arc::new(Notify::new());
        let started_clone = Arc::clone(&worker_started);
        let release_clone = Arc::clone(&worker_release);

        let service = CapstoneService::<1>::spawn(
            ServiceConfig {
                backpressure: BackpressurePolicy::WaitWithTimeout(Duration::from_millis(20)),
            },
            move |frame| {
                let started = Arc::clone(&started_clone);
                let release = Arc::clone(&release_clone);
                async move {
                    if frame.seq() == 1 {
                        started.notify_one();
                        release.notified().await;
                    }
                }
            },
        );
        let handle = service.handle();

        handle.submit_raw(&mk_wire(1)).await.unwrap();
        worker_started.notified().await;
        handle.submit_raw(&mk_wire(2)).await.unwrap();

        // انتهاء المهلة -> صفر تخصيص
        let wire3 = mk_wire(3);
        let frame_ref3 = decode_exact(&wire3).unwrap();
        let timeout_allocs = Arc::new(AtomicUsize::new(0));
        let timeout_allocs_clone = Arc::clone(&timeout_allocs);
        let timeout_res = handle
            .enqueue_with(move |slot| {
                timeout_allocs_clone.fetch_add(1, Ordering::Relaxed);
                slot.write_from(frame_ref3);
            })
            .await;
        assert_eq!(timeout_res, Err(ServiceError::BackpressureTimeout));
        assert_eq!(timeout_allocs.load(Ordering::Relaxed), 0);

        // توفر خانة أثناء الانتظار -> تخصيص واحد فقط
        let wire4 = mk_wire(4);
        let frame_ref4 = decode_exact(&wire4).unwrap();
        let ok_allocs = Arc::new(AtomicUsize::new(0));
        let ok_allocs_clone = Arc::clone(&ok_allocs);
        let release_task = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(5)).await;
            worker_release.notify_one();
        });
        let ok_res = handle
            .enqueue_with(move |slot| {
                ok_allocs_clone.fetch_add(1, Ordering::Relaxed);
                slot.write_from(frame_ref4);
            })
            .await;
        release_task.await.unwrap();
        assert_eq!(ok_res, Ok(()));
        assert_eq!(ok_allocs.load(Ordering::Relaxed), 1);

        let report = service.shutdown().await.unwrap();
        assert_eq!(report.frames_accepted, 3);
        assert_eq!(report.frames_processed, 3);
        assert_eq!(report.frames_rejected_backpressure, 1);

        // بعد الإغلاق -> صفر تخصيص
        let wire5 = mk_wire(5);
        let frame_ref5 = decode_exact(&wire5).unwrap();
        let closed_allocs = Arc::new(AtomicUsize::new(0));
        let closed_allocs_clone = Arc::clone(&closed_allocs);
        let closed_res = handle
            .enqueue_with(move |slot| {
                closed_allocs_clone.fetch_add(1, Ordering::Relaxed);
                slot.write_from(frame_ref5);
            })
            .await;
        assert_eq!(closed_res, Err(ServiceError::ShuttingDown));
        assert_eq!(closed_allocs.load(Ordering::Relaxed), 0);
    }
}

#[tokio::test]
async fn lazy_enqueue_skips_frame_allocation_on_worker_exit() {
    let mk_wire = mk_lazy_wire;

    // 3) WaitWithTimeout عند انهيار العامل -> يستيقظ فورًا بـ WorkerExited بصفر تخصيص
    {
        let worker_started = Arc::new(Notify::new());
        let trigger_panic = Arc::new(Notify::new());
        let started_clone = Arc::clone(&worker_started);
        let panic_clone = Arc::clone(&trigger_panic);

        let service = CapstoneService::<1>::spawn(
            ServiceConfig {
                backpressure: BackpressurePolicy::WaitWithTimeout(Duration::from_secs(5)),
            },
            move |frame| {
                let started = Arc::clone(&started_clone);
                let trigger = Arc::clone(&panic_clone);
                async move {
                    if frame.seq() == 1 {
                        started.notify_one();
                        trigger.notified().await;
                        panic!("simulated worker panic for lazy enqueue test");
                    }
                }
            },
        );
        let handle = service.handle();

        handle.submit_raw(&mk_wire(1)).await.unwrap();
        worker_started.notified().await;
        handle.submit_raw(&mk_wire(2)).await.unwrap();

        let wire3 = mk_wire(3);
        let panic_allocs = Arc::new(AtomicUsize::new(0));
        let panic_allocs_clone = Arc::clone(&panic_allocs);
        let waiter_handle = service.handle();
        let blocked_enqueue = tokio::spawn(async move {
            let frame_ref3 = decode_exact(&wire3).unwrap();
            waiter_handle
                .enqueue_with(move |slot| {
                    panic_allocs_clone.fetch_add(1, Ordering::Relaxed);
                    slot.write_from(frame_ref3);
                })
                .await
        });
        tokio::time::sleep(Duration::from_millis(10)).await;

        trigger_panic.notify_one();
        let waiter_res = tokio::time::timeout(Duration::from_millis(500), blocked_enqueue)
            .await
            .expect("waiter must wake immediately on worker panic")
            .expect("waiter task should not panic");
        assert_eq!(waiter_res, Err(ServiceError::WorkerExited));
        assert_eq!(panic_allocs.load(Ordering::Relaxed), 0);
        assert_eq!(service.shutdown().await, Err(ServiceError::WorkerExited));
    }
}

#[tokio::test]
async fn blocked_waiters_hold_no_pooled_slots_across_await() {
    let mk_wire = mk_lazy_wire;
    let worker_started = Arc::new(Notify::new());
    let worker_release = Arc::new(Notify::new());
    let started_clone = Arc::clone(&worker_started);
    let release_clone = Arc::clone(&worker_release);

    // السعة N = 2 -> إجمالي الخانات في الحوض N + 1 = 3 خانات.
    let service = CapstoneService::<2>::spawn(
        ServiceConfig {
            backpressure: BackpressurePolicy::WaitWithTimeout(Duration::from_secs(2)),
        },
        move |frame| {
            let started = Arc::clone(&started_clone);
            let release = Arc::clone(&release_clone);
            async move {
                if frame.seq() == 1 {
                    started.notify_one();
                    release.notified().await;
                }
            }
        },
    );
    let handle = service.handle();

    // 1) الإطار 1 قيد المعالجة داخل العامل (خانة واحدة مستأجرة)، والإطاران 2 و 3 يملآن الطابور (خانتان).
    handle.submit_raw(&mk_wire(1)).await.unwrap();
    worker_started.notified().await;
    handle.submit_raw(&mk_wire(2)).await.unwrap();
    handle.submit_raw(&mk_wire(3)).await.unwrap();

    // 2) إطلاق 8 منتجين متزامنين ينتظرون على WaitWithTimeout
    let mut waiters = Vec::new();
    for seq in 4..12u32 {
        waiters.push(spawn_submit_raw(&service, mk_wire(seq)));
    }
    tokio::time::sleep(Duration::from_millis(15)).await;

    // بينما ينتظر 8 منتجين عبر `.await`: الطابور ممتلئ (2) والعامل يحمل 1 -> 0 خانات مفقودة.
    {
        let guard = service.shared.lock_queue();
        assert_eq!(guard.len(), 2);
        assert_eq!(service.shared.pool.free_slots_len(), 0);
    }

    // 3) عند تحرير العامل، يكمل جميع المنتجين الثمانية دون أي تجويع وتعود جميع الخانات الـ 3 للحوض.
    worker_release.notify_one();
    for waiter in waiters {
        let res = tokio::time::timeout(Duration::from_secs(2), waiter)
            .await
            .expect("waiter must complete without slot starvation")
            .expect("waiter task should not panic");
        assert_eq!(res, Ok(()));
    }

    let report = service.shutdown().await.unwrap();
    assert_eq!(report.frames_accepted, 11);
    assert_eq!(report.frames_processed, 11);
    assert_eq!(report.frames_rejected_backpressure, 0);

    let guard = handle.shared.lock_queue();
    assert_eq!(guard.len(), 0);
    assert_eq!(handle.shared.pool.free_slots_len(), 3);
}

#[tokio::test]
async fn panicking_handler_returns_frame_lease_slot_to_unified_pool() {
    let mk_wire = mk_lazy_wire;
    let service = CapstoneService::<2>::spawn(ServiceConfig::default(), |frame| async move {
        if frame.seq() == 1 {
            panic!("simulated panic while holding FrameLease");
        }
    });
    let handle = service.handle();

    handle.submit_raw(&mk_wire(1)).await.unwrap();
    while !service.worker.as_ref().is_some_and(JoinHandle::is_finished) {
        tokio::task::yield_now().await;
    }

    // رغم ذعر المعالج، أعاد FrameLease::drop الخانة إلى قائمة الخانات الحرة داخل حوض الشريحة.
    {
        let guard = service.shared.lock_queue();
        assert_eq!(guard.len(), 0);
        assert_eq!(service.shared.pool.free_slots_len(), 3);
    }

    assert_eq!(service.shutdown().await, Err(ServiceError::WorkerExited));
}

#[tokio::test]
async fn try_enqueue_with_releases_locks_during_payload_copy() {
    let service = CapstoneService::<4>::spawn(ServiceConfig::default(), |_frame| async {});
    let handle = service.handle();
    let shared = Arc::clone(&service.shared);
    assert_eq!(shared.pool.slab_len(), 5);

    let wire = mk_lazy_wire(7);
    let frame_ref = decode_exact(&wire).unwrap();
    let locks_released = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let locks_released_clone = Arc::clone(&locks_released);

    handle
        .enqueue_with(move |slot| {
            let queue_free = shared.queue.try_lock().is_ok();
            let free_list_free = shared.pool.try_lock_free_slots().is_ok();
            locks_released_clone.store(queue_free && free_list_free, Ordering::Release);
            slot.write_from(frame_ref);
        })
        .await
        .unwrap();

    assert!(
        locks_released.load(Ordering::Acquire),
        "payload writer closure must execute outside both queue and free-list locks"
    );
    let report = service.shutdown().await.unwrap();
    assert_eq!(report.frames_accepted, 1);
    assert_eq!(report.frames_processed, 1);
}

#[tokio::test]
async fn panicking_payload_writer_returns_slot_index_and_capacity() {
    let service = CapstoneService::<2>::spawn(ServiceConfig::default(), |_frame| async {});
    let handle = service.handle();

    let panic_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut writer = Some(|_slot: &mut FrameSlot| {
            panic!("simulated panic during lock-free payload copy");
        });
        let _ = service.shared.try_enqueue_with(&mut writer);
    }));
    assert!(panic_res.is_err());

    assert_eq!(service.shared.pool.free_slots_len(), 3);
    assert_eq!(
        service.shared.counters.reserved_len.load(Ordering::Acquire),
        0
    );
    assert_eq!(handle.queued_len(), 0);

    handle.submit_raw(&mk_lazy_wire(1)).await.unwrap();
    handle.submit_raw(&mk_lazy_wire(2)).await.unwrap();
    let report = service.shutdown().await.unwrap();
    assert_eq!(report.frames_accepted, 2);
    assert_eq!(report.frames_processed, 2);
    assert_eq!(handle.shared.pool.free_slots_len(), 3);
}
