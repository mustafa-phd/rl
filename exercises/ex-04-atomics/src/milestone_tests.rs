use super::*;
use rl_test_utils::assert_send_future;
use std::sync::atomic::AtomicUsize;
use std::task::Waker;
use std::thread;

#[derive(Default)]
struct YieldOnce {
    yielded: bool,
}

impl Future for YieldOnce {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if self.yielded {
            Poll::Ready(())
        } else {
            self.yielded = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }
}

#[test]
fn milestone_bounded_permits_enforce_cap_and_release_on_drop_under_contention() {
    let pool = BoundedPermitPool::new(3);
    let peak_active = AtomicUsize::new(0);
    let completed = AtomicUsize::new(0);

    thread::scope(|s| {
        for _ in 0..8 {
            s.spawn(|| {
                for _ in 0..40 {
                    if let Some(_guard) = pool.try_acquire() {
                        let cur = pool.active();
                        assert!(
                            cur >= 1 && cur <= pool.max_in_flight(),
                            "التزامن النشط {cur} يجب أن يبقى ضمن 1..={}",
                            pool.max_in_flight()
                        );
                        peak_active.fetch_max(cur, Ordering::AcqRel);
                        completed.fetch_add(1, Ordering::Relaxed);
                        thread::yield_now();
                    }
                }
            });
        }
    });

    assert_eq!(
        pool.active(),
        0,
        "يجب تحرير جميع التصاريح بعد انتهاء الخيوط"
    );
    assert!(completed.load(Ordering::Relaxed) >= 3);
    assert!(peak_active.load(Ordering::Acquire) <= 3);

    let g1 = pool.try_acquire().expect("permit 1");
    let g2 = pool.try_acquire().expect("permit 2");
    let g3 = pool.try_acquire().expect("permit 3");
    assert!(
        pool.try_acquire().is_none(),
        "يجب رفض التصريح الرابع عند الامتلاء"
    );
    drop(g2);
    assert!(
        pool.try_acquire().is_some(),
        "يجب تحرير مقعد فور إسقاط الحارس"
    );
    drop((g1, g3));
    assert_eq!(pool.active(), 0);
}

#[test]
fn milestone_cancel_safe_command_stream_survives_mid_flight_drop() {
    // اختبار مباشر لطريقتي MilestoneFrameBuffer::push_bytes و try_decode_next:
    // التخزين الجزئي (< 4 بايت يعيد None)، وفكّ Big-Endian، والحفاظ على البايتات الفائضة
    let mut direct_buf = MilestoneFrameBuffer::new();
    assert_eq!(direct_buf.buffered_len(), 0);
    assert_eq!(direct_buf.try_decode_next(), None);

    direct_buf.push_bytes(&[0x01, 0x02]);
    assert_eq!(direct_buf.buffered_len(), 2);
    assert_eq!(direct_buf.try_decode_next(), None);

    direct_buf.push_bytes(&[0x03]);
    assert_eq!(direct_buf.buffered_len(), 3);
    assert_eq!(direct_buf.try_decode_next(), None);

    // إكمال الإطار الأول (0x0102, 0x0304) مع 3 بايت فائضة من الإطار الثاني
    direct_buf.push_bytes(&[0x04, 0x00, 0x07, 0x12]);
    assert_eq!(direct_buf.buffered_len(), 7);
    assert_eq!(
        direct_buf.try_decode_next(),
        Some(DecodedCommand {
            term: 0x0102,
            task_id: 0x0304,
        })
    );
    assert_eq!(direct_buf.buffered_len(), 3);
    assert_eq!(direct_buf.try_decode_next(), None);

    // استكمال البايت الأخير للإطار الثاني والتحقق من إفراغ المخزن تمامًا
    direct_buf.push_bytes(&[0x34]);
    assert_eq!(
        direct_buf.try_decode_next(),
        Some(DecodedCommand {
            term: 7,
            task_id: 0x1234,
        })
    );
    assert_eq!(direct_buf.buffered_len(), 0);
    assert_eq!(direct_buf.try_decode_next(), None);

    let mut stream = ChunkedStream::new();
    let mut buffer = MilestoneFrameBuffer::new();
    let mut cx = Context::from_waker(Waker::noop());

    // وصول نصف الإطار الأول فقط ثم إسقاط الـ Future في منتصف القراءة
    stream.push_chunk(&[0x00, 0x05]);
    {
        let mut fut = std::pin::pin!(MilestoneFrameFuture::new(&mut stream, &mut buffer));
        assert_eq!(fut.as_mut().poll(&mut cx), Poll::Pending);
    }
    assert_eq!(buffer.buffered_len(), 2);

    // استئناف بـ Future جديد بعد وصول بقية الأمر الأول + الأمر الثاني كاملًا
    stream.push_chunk(&[0x00, 0x2A, 0x00, 0x06, 0x01, 0x02]);
    {
        let mut resumed = std::pin::pin!(MilestoneFrameFuture::new(&mut stream, &mut buffer));
        assert_eq!(
            resumed.as_mut().poll(&mut cx),
            Poll::Ready(DecodedCommand {
                term: 5,
                task_id: 42
            })
        );
    }
    assert_eq!(buffer.buffered_len(), 4);

    // الأمر الثاني جاهز مباشرة من المخزن الخارجي دون دفعات جديدة
    let mut second = std::pin::pin!(MilestoneFrameFuture::new(&mut stream, &mut buffer));
    assert_eq!(
        second.as_mut().poll(&mut cx),
        Poll::Ready(DecodedCommand {
            term: 6,
            task_id: 0x0102
        })
    );
    assert_eq!(buffer.buffered_len(), 0);
}

#[test]
fn milestone_fenced_coordinator_try_new_validates_bounds_without_panicking() {
    assert_eq!(
        FencedTaskCoordinator::try_new(0).err(),
        Some(CoordinatorError::ZeroClusterNodes)
    );
    assert_eq!(
        FencedTaskCoordinator::try_new(MAX_CLUSTER_NODES + 1).err(),
        Some(CoordinatorError::ClusterNodesTooLarge {
            requested: MAX_CLUSTER_NODES + 1,
            max: MAX_CLUSTER_NODES,
        })
    );
    assert_eq!(
        FencedTaskCoordinator::try_with_capacity(3, 0).err(),
        Some(CoordinatorError::ZeroMaxCommitted)
    );
    assert_eq!(
        FencedTaskCoordinator::try_with_capacity(3, MAX_COMMITTED_TASKS + 1).err(),
        Some(CoordinatorError::MaxCommittedTooLarge {
            requested: MAX_COMMITTED_TASKS + 1,
            max: MAX_COMMITTED_TASKS,
        })
    );
    let coord = FencedTaskCoordinator::try_with_capacity(3, 8).expect("valid coordinator config");
    assert_eq!(coord.max_committed(), 8);
    assert_eq!(coord.current_term(), 0);
}

#[test]
fn milestone_async_submit_is_send_and_deduplicates_idempotency_keys() {
    let milestone_ast = ex_guard_kit::ParsedSource::parse(include_str!("milestone.rs"))
        .expect("milestone.rs must parse cleanly");
    milestone_ast
        .assert_non_exhaustive("src/milestone.rs", &["CoordinatorError"])
        .expect("حارس #[non_exhaustive] على CoordinatorError");

    let coord = Arc::new(Mutex::new(
        FencedTaskCoordinator::try_new(5).expect("valid cluster size"),
    ));
    let mut cx = Context::from_waker(Waker::noop());

    {
        let mut first_fut = std::pin::pin!(assert_send_future(submit_fenced_async(
            Arc::clone(&coord),
            2,
            3,
            String::from("order-101"),
            7,
            YieldOnce::default(),
        )));
        assert_eq!(
            first_fut.as_mut().poll(&mut cx),
            Poll::Pending,
            "يجب أن يعلّق submit_fenced_async عند _yield_point.await في الاستطلاع الأول"
        );
        {
            let guard = coord
                .try_lock()
                .expect("يجب تحرير MutexGuard للمنسّق قبل التعليق عند .await");
            assert_eq!(
                guard.committed_entries().get("order-101"),
                Some(&(2, 7)),
                "يجب إتمام commit_fenced وتحرير القفل قبل التعليق عند _yield_point.await"
            );
        }
        assert_eq!(
            first_fut.as_mut().poll(&mut cx),
            Poll::Ready(Ok(CommitOutcome::Committed))
        );
    }

    {
        let mut dup_fut = std::pin::pin!(assert_send_future(submit_fenced_async(
            Arc::clone(&coord),
            2,
            3,
            String::from("order-101"),
            99,
            YieldOnce::default(),
        )));
        assert_eq!(
            dup_fut.as_mut().poll(&mut cx),
            Poll::Pending,
            "يجب أن يعلّق الاستدعاء المكرّر أيضًا عند _yield_point.await"
        );
        assert!(
            coord.try_lock().is_ok(),
            "يجب أن يكون قفل المنسّق محرَّرًا أثناء تعليق الاستدعاء المكرّر"
        );
        assert_eq!(
            dup_fut.as_mut().poll(&mut cx),
            Poll::Ready(Ok(CommitOutcome::Duplicate))
        );
    }

    let guard = coord.lock().expect("coordinator lock not poisoned");
    assert_eq!(guard.committed_entries().get("order-101"), Some(&(2, 7)));
}

#[test]
fn milestone_fenced_quorum_commit_rejects_stale_terms_and_is_deterministic() {
    let mut coord = FencedTaskCoordinator::try_new(5).expect("valid cluster size");

    // نصاب 5 عقد هو 3 -> صوتان فقط غير كافيين ولا يرفعان الدورة
    assert_eq!(
        coord.commit_fenced(3, 2, "job-b", 10),
        Err(CoordinatorError::InsufficientQuorum {
            votes: 2,
            required: 3
        })
    );
    assert_eq!(coord.current_term(), 0);

    // التزام ناجح في الدورة 3 بنصاب 3
    assert_eq!(
        coord.commit_fenced(3, 3, "job-b", 10),
        Ok(CommitOutcome::Committed)
    );
    assert_eq!(coord.current_term(), 3);

    // رفض قائد متقادم من الدورة 2
    assert_eq!(
        coord.commit_fenced(2, 5, "job-a", 11),
        Err(CoordinatorError::StaleTerm {
            current_term: 3,
            got_term: 2
        })
    );

    // التزام ثانٍ في دورة أعلى يثبت الترتيب الحتمي لـ BTreeMap
    assert_eq!(
        coord.commit_fenced(4, 4, "job-a", 12),
        Ok(CommitOutcome::Committed)
    );
    let keys: Vec<&str> = coord
        .committed_entries()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(keys, vec!["job-a", "job-b"]);
}

#[test]
fn milestone_fenced_coordinator_enforces_committed_capacity_bound() {
    let mut coord = FencedTaskCoordinator::try_with_capacity(3, 2).expect("valid coordinator");
    assert_eq!(coord.max_committed(), 2);

    assert_eq!(
        coord.commit_fenced(1, 2, "key-1", 10),
        Ok(CommitOutcome::Committed)
    );
    assert_eq!(
        coord.commit_fenced(1, 2, "key-2", 20),
        Ok(CommitOutcome::Committed)
    );
    // المفتاح المكرر لا يستهلك سعة جديدة
    assert_eq!(
        coord.commit_fenced(1, 2, "key-1", 99),
        Ok(CommitOutcome::Duplicate)
    );
    // مفتاح جديد ثالث يتجاوز السقف ويُرفض بفشل مغلق
    assert_eq!(
        coord.commit_fenced(2, 2, "key-3", 30),
        Err(CoordinatorError::CapacityExceeded { max: 2 })
    );
    assert_eq!(coord.committed_entries().len(), 2);
}
