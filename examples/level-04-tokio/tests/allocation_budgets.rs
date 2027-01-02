//! اختبارات ميزانية التخصيص الصفرية (`rl-alloc-counter`) لمسارات الرفض السريع في
//! [`DedicatedCpuPool::try_compute`] وتأطير [`read_frame_cancel_safe`] الصفري النسخ.

#![cfg(test)]
use bytes::BytesMut;
use level_04_tokio::async_internals::read_frame_cancel_safe;
use level_04_tokio::bft_dst::{BftCluster, BlockId, Proposal, ReplicaId, View};
use level_04_tokio::blocking_isolation::{BlockingError, DedicatedCpuPool};
use level_04_tokio::durable_queue::{
    DeadLetterOutcome, DurableJobStore, EnqueueOutcome, FailOutcome,
};
use level_04_tokio::raft_dst::{
    FaultConfig, Network, NodeId, RaftNode, Role, Rpc, SimClock, SimCluster, SimRng, TickClock,
};
use rl_alloc_counter::AllocDelta;
use std::collections::BTreeSet;
use std::future::Future;
use std::num::{NonZeroU32, NonZeroUsize};
use std::sync::{Arc, Barrier};
use std::task::{Context, Poll, Waker};
use std::time::Duration;
use tokio::time::Instant;

fn poll_zero_allocs<F: Future>(label: &str, fut: F) -> Poll<F::Output> {
    ALLOC.assert_zero_allocs(label, || {
        let mut fut = std::pin::pin!(fut);
        let mut cx = Context::from_waker(Waker::noop());
        fut.as_mut().poll(&mut cx)
    })
}

rl_alloc_counter::allocation_budget_suite! {
    /// يشغّل اختبارات ميزانية التخصيص تسلسليًا داخل دالة اختبار واحدة على خيط واحد
    /// لضمان قياس حتمي خالٍ من ضجيج الاختبارات المتوازية.
    test overload_closed_rejection_and_ready_frame_perform_zero_heap_allocations {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build current_thread tokio runtime");

    // 1) إثبات 0 تخصيصات عند رفض الحمل الزائد (`BlockingError::Overloaded`) في `DedicatedCpuPool::try_compute`
    let workers = const { NonZeroUsize::new(1).unwrap() };
    let queue_cap = const { NonZeroUsize::new(1).unwrap() };
    let pool =
        Arc::new(DedicatedCpuPool::new(workers, queue_cap).expect("spawn dedicated cpu pool"));

    let worker_entered = Arc::new(Barrier::new(2));
    let worker_release = Arc::new(Barrier::new(2));
    let entered_clone = Arc::clone(&worker_entered);
    let release_clone = Arc::clone(&worker_release);

    // تشغل المهمة الأولى العامل الوحيد وتُمسك به عند الحاجز
    let pool_for_active = Arc::clone(&pool);
    let active_thread = std::thread::spawn(move || {
        let rt_bg = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("bg rt");
        rt_bg.block_on(pool_for_active.try_compute(move || {
            entered_clone.wait();
            release_clone.wait();
            1usize
        }))
    });

    // انتظر حتى يسحب العامل المهمة الأولى ويدخل الحاجز
    worker_entered.wait();

    {
        // املأ الخانة الوحيدة في الطابور (capacity = 1) حتميًا باستطلاع واحد على الخيط الحالي
        let mut queued_fut = std::pin::pin!(pool.try_compute(|| 2usize));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(queued_fut.as_mut().poll(&mut cx), Poll::Pending));

        // الآن الطابور ممتلئ والعامل مشغول: يجب أن يرفض `try_compute` فورًا بصفر تخصيصات على الكومة!
        let overloaded_res = poll_zero_allocs("overload rejection", pool.try_compute(|| 123usize));
        assert_eq!(overloaded_res, Poll::Ready(Err(BlockingError::Overloaded)));

        // حرّر العامل وأكمل المهمتين ثم أغلق الطابور لاختبار الرفض المغلق
        worker_release.wait();
        assert_eq!(active_thread.join().unwrap(), Ok(1));
        assert_eq!(rt.block_on(queued_fut), Ok(2));
    }

    // 2) إثبات 0 تخصيصات عند إرسال مهمة إلى مجمّع مغلق (`BlockingError::Closed`)
    pool.close();
    let closed_res = poll_zero_allocs("closed-pool rejection", pool.try_compute(|| 456usize));
    assert_eq!(closed_res, Poll::Ready(Err(BlockingError::Closed)));

    let Ok(pool) = Arc::try_unwrap(pool) else {
        panic!("expected sole owner of pool");
    };
    rt.block_on(pool.shutdown());

    // 3) إثبات 0 تخصيصات نسخ للإطار في `read_frame_cancel_safe` عندما تكون البايتات جاهزة في `BytesMut`
    //    (بعد ترقية `BytesMut` الأولى لمرة واحدة إلى مخزن مشترك `KIND_ARC`، لا يُخصَّص أي بايت لإطارات `Bytes` اللاحقة)
    rt.block_on(async {
        let (_client, mut server) = tokio::io::duplex(64);
        let mut buf = BytesMut::with_capacity(64);
        buf.extend_from_slice(b"WARMABCD1234");

        // تسخين أولي لترقية `BytesMut` الداخلية إلى `KIND_ARC` المشترك لمرة واحدة
        let warm = read_frame_cancel_safe(&mut server, &mut buf, 4, Duration::from_secs(1))
            .await
            .expect("warm read")
            .expect("warm 4-byte frame");
        assert_eq!(warm.as_ref(), b"WARM");

        let res = poll_zero_allocs(
            "zero-copy Bytes framing via split_to().freeze()",
            read_frame_cancel_safe(&mut server, &mut buf, 4, Duration::from_secs(1)),
        );
        let frame = match res {
            Poll::Ready(Ok(Some(bytes))) => bytes,
            other => panic!("expected ready 4-byte frame, got {other:?}"),
        };
        assert_eq!(frame.as_ref(), b"ABCD");
        assert_eq!(&buf[..], b"1234");
    });

    assert_durable_job_store_disk_and_memory_noops_zero_allocs();
    assert_raft_and_bft_invariant_checks_zero_allocs();
}
}

/// يثبت عبر `rl-alloc-counter` أن استطلاعات `claim_next` الخاملة، وإدراجات `enqueue` المكرّرة،
/// وفحوص العقود المنتهية/القديمة على مخزن [`DurableJobStore`] المدعوم بالقرص (والذاكرة)
/// تُنجز بصفر تخصيصات كومة (`AllocDelta::ZERO`) وصفر كتابات قرص.
fn assert_durable_job_store_disk_and_memory_noops_zero_allocs() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build current_thread tokio runtime");

    let temp_dir = std::env::temp_dir().join(format!(
        "level_04_tokio_alloc_durable_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&temp_dir);
    let db_path = temp_dir.join("jobs.snapshot");
    let attempts = const { NonZeroU32::new(3).unwrap() };

    rt.block_on(async {
        let disk_store = DurableJobStore::open(&db_path)
            .await
            .expect("open disk-backed durable store");
        let mem_store = DurableJobStore::new();
        let t0 = Instant::now();

        for (label, store) in [("disk", &disk_store), ("memory", &mem_store)] {
            assert_durable_store_noop_and_stale_lease_zero_allocs(label, store, attempts, t0).await;
        }

        assert_durable_store_memory_hot_path_zero_allocs(attempts).await;
    });

    let _ = std::fs::remove_dir_all(&temp_dir);
}

async fn assert_durable_store_noop_and_stale_lease_zero_allocs(
    label: &str,
    store: &DurableJobStore,
    attempts: NonZeroU32,
    t0: Instant,
) {
    // 1) تهيئة مخزن غير فارغ بمهمة مؤجَّلة ومهمة مستأجَرة
    let EnqueueOutcome::Enqueued(dup_id) = store
        .enqueue(
            "order:dup-key",
            "payload-1",
            attempts,
            t0 + Duration::from_secs(60),
        )
        .await
        .expect("enqueue delayed job")
    else {
        panic!("expected fresh enqueue");
    };
    let many_attempts = const { NonZeroU32::new(10).unwrap() };
    let EnqueueOutcome::Enqueued(leased_id) = store
        .enqueue("order:leased", "payload-2", many_attempts, t0)
        .await
        .expect("enqueue ready job")
    else {
        panic!("expected fresh enqueue");
    };
    let stale_1 = store
        .claim_next("worker-1", Duration::from_secs(1), t0)
        .await
        .expect("claim job 1")
        .expect("stale lease 1");
    assert_eq!(stale_1.id(), leased_id);
    let stale_2 = store
        .claim_next(
            "worker-2",
            Duration::from_secs(1),
            t0 + Duration::from_secs(2),
        )
        .await
        .expect("claim job 2")
        .expect("stale lease 2");
    let stale_3 = store
        .claim_next(
            "worker-3",
            Duration::from_secs(1),
            t0 + Duration::from_secs(4),
        )
        .await
        .expect("claim job 3")
        .expect("stale lease 3");
    let stale_4 = store
        .claim_next(
            "worker-4",
            Duration::from_secs(1),
            t0 + Duration::from_secs(6),
        )
        .await
        .expect("claim job 4")
        .expect("stale lease 4");
    let _active_lease = store
        .claim_next(
            "worker-5",
            Duration::from_secs(60),
            t0 + Duration::from_secs(8),
        )
        .await
        .expect("claim active job")
        .expect("active lease");
    let t_active = t0 + Duration::from_secs(9);

    // 2) سحب خامل (لا مهام جاهزة ولا عقود منتهية): يجب أن يكون AllocDelta::ZERO
    let idle_res = poll_zero_allocs(
        label,
        store.claim_next("worker-idle", Duration::from_secs(10), t_active),
    );
    assert_eq!(idle_res, Poll::Ready(Ok(None)));

    // 3) إدراج مكرّر بنفس مفتاح عدم التكرار: يجب أن يكون AllocDelta::ZERO
    let dup_res = poll_zero_allocs(
        label,
        store.enqueue("order:dup-key", "ignored-payload", attempts, t_active),
    );
    assert_eq!(dup_res, Poll::Ready(Ok(EnqueueOutcome::Duplicate(dup_id))));

    // 4) انتقالات عقود قديمة/غير مطابقة (renew, ack, fail_or_dlq, dead_letter, release): AllocDelta::ZERO
    let renew_res = poll_zero_allocs(
        "stale renew_lease",
        store.renew_lease(&stale_1, Duration::from_secs(10), t_active),
    );
    assert_eq!(renew_res, Poll::Ready(Ok(false)));

    let ack_res = poll_zero_allocs("stale ack_completed", store.ack_completed(stale_1));
    assert_eq!(ack_res, Poll::Ready(Ok(false)));

    let fail_res = poll_zero_allocs(
        "stale fail_or_dlq",
        store.fail_or_dlq(
            stale_2,
            "stale error must not allocate",
            Duration::from_secs(5),
            t_active,
        ),
    );
    assert_eq!(fail_res, Poll::Ready(Ok(FailOutcome::StaleLeaseIgnored)));

    let dlq_res = poll_zero_allocs(
        "stale dead_letter",
        store.dead_letter(stale_3, "stale permanent error must not allocate"),
    );
    assert_eq!(
        dlq_res,
        Poll::Ready(Ok(DeadLetterOutcome::StaleLeaseIgnored))
    );

    let rel_res = poll_zero_allocs(
        "stale release_lease",
        store.release_lease(stale_4, t_active),
    );
    assert_eq!(rel_res, Poll::Ready(Ok(false)));
}

/// يثبت 0 تخصيصات كومة على المسار الساخن لسحب/استرداد/تمديد/تأكيد المهام في الذاكرة
/// (يثبت أن `apply_wal_entry(WalEntry::Claim)` لا ينسخ `JobStatus` ولا يخصّص على الكومة).
async fn assert_durable_store_memory_hot_path_zero_allocs(attempts: NonZeroU32) {
    let hot_store = DurableJobStore::new();
    let worker_id: Arc<str> = Arc::from("worker-hot");
    let t_hot = Instant::now();

    // تسخين فهارس BTreeSet و VecDeque بمهام تمهيدية حتى لا تخصّص العقد الجذرية أثناء القياس
    let EnqueueOutcome::Enqueued(warm_done) = hot_store
        .enqueue("hot:warm-done", "p", attempts, t_hot)
        .await
        .expect("enqueue warm_done")
    else {
        panic!("expected fresh enqueue");
    };
    let warm_leased = hot_store
        .claim_next(Arc::clone(&worker_id), Duration::from_secs(60), t_hot)
        .await
        .expect("claim warm_done")
        .expect("warm_done leased");
    assert_eq!(warm_leased.id(), warm_done);
    assert!(
        hot_store
            .ack_completed(warm_leased)
            .await
            .expect("ack warm_done")
    );

    // إبقاء مهمة مستأجَرة وأخرى مؤجّلة في الفهارس للحفاظ على العقد الجذرية مخصّصة مسبقًا
    hot_store
        .enqueue("hot:anchor-leased", "p", attempts, t_hot)
        .await
        .expect("enqueue anchor leased");
    let _anchor_leased = hot_store
        .claim_next(Arc::clone(&worker_id), Duration::from_secs(600), t_hot)
        .await
        .expect("claim anchor leased")
        .expect("anchor leased");
    hot_store
        .enqueue(
            "hot:anchor-queued",
            "p",
            attempts,
            t_hot + Duration::from_secs(600),
        )
        .await
        .expect("enqueue anchor queued");

    let EnqueueOutcome::Enqueued(target_id) = hot_store
        .enqueue("hot:target", "payload-hot", attempts, t_hot)
        .await
        .expect("enqueue target")
    else {
        panic!("expected fresh enqueue");
    };

    let claim_res = poll_zero_allocs(
        "hot-path claim_next / apply_wal_entry(Claim)",
        hot_store.claim_next(Arc::clone(&worker_id), Duration::from_secs(10), t_hot),
    );
    let leased = match claim_res {
        Poll::Ready(Ok(Some(job))) => job,
        other => panic!("expected claimed target job, got {other:?}"),
    };
    assert_eq!(leased.id(), target_id);

    let renew_ok_res = poll_zero_allocs(
        "hot-path renew_lease",
        hot_store.renew_lease(
            &leased,
            Duration::from_secs(10),
            t_hot + Duration::from_secs(1),
        ),
    );
    assert_eq!(renew_ok_res, Poll::Ready(Ok(true)));

    let reclaim_res = poll_zero_allocs(
        "hot-path expired-lease reclaim",
        hot_store.claim_next(
            Arc::clone(&worker_id),
            Duration::from_secs(10),
            t_hot + Duration::from_secs(20),
        ),
    );
    let reclaimed = match reclaim_res {
        Poll::Ready(Ok(Some(job))) => job,
        other => panic!("expected reclaimed target job, got {other:?}"),
    };
    assert_eq!(reclaimed.id(), target_id);

    let ack_ok_res = poll_zero_allocs("hot-path ack_completed", hot_store.ack_completed(reclaimed));
    assert_eq!(ack_ok_res, Poll::Ready(Ok(true)));
}

/// يثبت عبر `rl-alloc-counter` أن فحوص ثوابت الأمان في [`SimCluster::verify_invariants`]
/// و[`BftCluster::check_safety`] وكذلك بث النبضات الدافئ في `RaftNode::broadcast_append_entries`
/// تُنجَز بصفر تخصيصات كومة (`AllocDelta::ZERO`)، وأن نسخ اللاحقة عبر أقران متعددين لا يخصّص
/// أي `BTreeMap` على الكومة.
fn assert_raft_and_bft_invariant_checks_zero_allocs() {
    assert_raft_invariants_zero_allocs();
    assert_bft_safety_and_warm_view_zero_allocs();
    assert_raft_broadcast_append_entries_alloc_budget();
}

/// يسخّن عنقود Raft من 5 عقد (انتخاب + التزام أوامر + ضغط سجل + ReadIndex)
/// ثم يقيس `SimCluster::verify_invariants` بصفر تخصيصات كومة.
fn assert_raft_invariants_zero_allocs() {
    let faults = FaultConfig {
        drop_percent: 0,
        min_delay: 1,
        max_delay: 2,
    };
    let mut cluster = SimCluster::try_new(42, 5, faults).expect("valid 5-node Raft cluster");
    cluster
        .try_run_ticks(120)
        .expect("raft invariants must hold");
    let leader = cluster.current_leader().expect("elected Raft leader");
    for cmd in ["op-1", "op-2", "op-3"] {
        assert!(cluster.submit_command(cmd).is_some());
    }
    cluster
        .try_run_ticks(40)
        .expect("raft invariants must hold");
    assert!(cluster.compact_node_log(leader, 2));
    let fence_round = cluster
        .begin_read_fence(leader)
        .expect("leader read fence round");
    cluster
        .try_run_ticks(20)
        .expect("raft invariants must hold");
    assert!(cluster.is_read_fence_confirmed(leader, fence_round));

    let raft_res = ALLOC.assert_zero_allocs("SimCluster::verify_invariants", || {
        cluster.verify_invariants()
    });
    assert_eq!(raft_res, Ok(()));
}

/// يسخّن عنقود BFT عبر عدة جولات صادقة وجولة ازدواجية ثم يقيس `BftCluster::check_safety`
/// وإعادة تشغيل جولة صادقة دافئة عبر `InlineQcs` بصفر تخصيصات كومة.
fn assert_bft_safety_and_warm_view_zero_allocs() {
    let byzantine = BTreeSet::from([ReplicaId::new(3)]);
    let mut bft_cluster =
        BftCluster::try_with_standard_quorum(4, byzantine).expect("valid 4-node BFT cluster");
    let mut all_commit_qcs = Vec::new();
    let mut prev_prepare_qc = None;
    let mut view3_justify_qc = None;
    for view_num in 1..=3u64 {
        if view_num == 3 {
            view3_justify_qc = prev_prepare_qc;
        }
        let proposal = Proposal {
            view: View::new(view_num),
            block_id: BlockId::new(100),
            payload: Arc::from(format!("tx-{view_num}")),
            justify_qc: prev_prepare_qc,
        };
        let outcome = bft_cluster
            .run_honest_view(&proposal)
            .expect("honest view must succeed");
        assert!(outcome.safety_preserved);
        prev_prepare_qc = outcome.prepare_qcs.first().copied();
        all_commit_qcs.extend(outcome.commit_qcs);
    }
    assert_eq!(all_commit_qcs.len(), 3);

    // تشغيل جولة ازدواجية أيضًا للتأكد من سلامة `run_equivocating_view` وإعادة استخدام EMPTY_PAYLOAD.
    let equiv = bft_cluster
        .run_equivocating_view(
            View::new(4),
            BlockId::new(401),
            BlockId::new(402),
            &[ReplicaId::new(0)],
            &[ReplicaId::new(1), ReplicaId::new(2)],
        )
        .expect("equivocating view must succeed");
    assert!(equiv.safety_preserved);

    let bft_safe = ALLOC.assert_zero_allocs("BftCluster::check_safety", || {
        bft_cluster.check_safety(&all_commit_qcs)
    });
    assert!(bft_safe);

    // إعادة تشغيل جولة صادقة دافئة (مفاتيح BTreeMap موجودة مسبقًا): يجب أن تنفّذ بصفر تخصيصات كومة بفضل InlineQcs
    let warm_proposal = Proposal {
        view: View::new(3),
        block_id: BlockId::new(100),
        payload: Arc::from("warm-view"),
        justify_qc: view3_justify_qc,
    };
    let warm_outcome = ALLOC
        .assert_zero_allocs("warm BftCluster::run_honest_view via InlineQcs", || {
            bft_cluster.run_honest_view(&warm_proposal)
        })
        .expect("warm honest view must succeed");
    assert!(warm_outcome.safety_preserved);
    assert_eq!(warm_outcome.prepare_qcs.len(), 1);
    assert_eq!(warm_outcome.commit_qcs.len(), 1);
}

/// يقيس المسار الدافئ في `RaftNode::broadcast_append_entries`:
/// - بث النبضات للأقران المواكبين: `AllocDelta::ZERO`.
/// - بث لاحقة مشتركة إلى 4 أقران بنفس `next_index`: تخصيص واحد فقط لشريحة `Arc<[LogEntry]>`
///   بلا أي تخصيص `BTreeMap` على الكومة.
fn assert_raft_broadcast_append_entries_alloc_budget() {
    struct PreallocatedNet {
        sent: Vec<(NodeId, Rpc)>,
    }
    impl Network for PreallocatedNet {
        fn send(&mut self, _from: NodeId, to: NodeId, rpc: Rpc) {
            self.sent.push((to, rpc));
        }
    }

    let mut clock = SimClock::new();
    let mut rng = SimRng::new(99);
    let mut net = PreallocatedNet {
        sent: Vec::with_capacity(16),
    };
    let mut trace = Vec::with_capacity(16);
    let mut node = RaftNode::try_new(NodeId::new(0), 5, &clock, &mut rng).expect("valid RaftNode");
    node.start_election(&clock, &mut rng, &mut net, &mut trace);
    let term = node.current_term();
    for peer in 1..=2 {
        node.handle_rpc(
            NodeId::new(peer),
            Rpc::RequestVoteReply {
                term,
                vote_granted: true,
            },
            &clock,
            &mut rng,
            &mut net,
            &mut trace,
        );
    }
    assert_eq!(node.role(), Role::Leader);

    // مزامنة جميع الأقران الأربعة مع مدخل NoOp الابتدائي
    let last_idx = node.last_log_index();
    for peer in 1..=4 {
        node.handle_rpc(
            NodeId::new(peer),
            Rpc::AppendEntriesReply {
                term,
                success: true,
                match_index: last_idx,
                read_round: 0,
            },
            &clock,
            &mut rng,
            &mut net,
            &mut trace,
        );
    }

    // تسخين نبضة أولى لتهيئة `EMPTY_LOG_ENTRIES` وسعة `VecDeque` مرة واحدة
    let first_hb = node.heartbeat_deadline().expect("leader heartbeat");
    clock.advance(first_hb - clock.now());
    net.sent.clear();
    node.on_tick(&clock, &mut rng, &mut net, &mut trace);
    assert_eq!(net.sent.len(), 4);

    // قياس نبضة دافئة: يجب أن تُنجز بصفر تخصيصات كومة
    let next_hb = node.heartbeat_deadline().expect("next leader heartbeat");
    clock.advance(next_hb - clock.now());
    net.sent.clear();
    ALLOC.assert_zero_allocs("warm RaftNode heartbeat broadcast_append_entries", || {
        node.on_tick(&clock, &mut rng, &mut net, &mut trace);
    });
    assert_eq!(net.sent.len(), 4);

    // قياس نسخ مدخل جديد إلى 4 أقران بنفس next_index: تخصيص واحد فقط لـ Arc<[LogEntry]> وصفر لـ BTreeMap
    let shared_cmd: Arc<str> = Arc::from("warm-cmd");
    net.sent.clear();
    let appended_idx = ALLOC.assert_exact_allocs(
        "replicating shared suffix to 4 peers (single Arc<[LogEntry]>)",
        AllocDelta::new(1, 0),
        || node.append_client_command(Arc::clone(&shared_cmd), &clock, &mut net, &mut trace),
    );
    assert_eq!(appended_idx, Some(last_idx + 1));
    assert_eq!(net.sent.len(), 4);
    let mut first_arc: Option<Arc<[level_04_tokio::raft_dst::LogEntry]>> = None;
    for (_, rpc) in &net.sent {
        let Rpc::AppendEntries { entries, .. } = rpc else {
            panic!("expected AppendEntries RPC");
        };
        assert_eq!(entries.len(), 1);
        if let Some(ref first) = first_arc {
            assert!(
                Arc::ptr_eq(first, entries),
                "stack suffix cache must share the exact same Arc<[LogEntry]> across peers"
            );
        } else {
            first_arc = Some(Arc::clone(entries));
        }
    }
}
