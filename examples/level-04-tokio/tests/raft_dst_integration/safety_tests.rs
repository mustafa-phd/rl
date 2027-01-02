#[allow(unused_imports)]
use super::*;

#[test]
fn multi_seed_raft_safety_under_drop_and_reorder() {
    let faults = FaultConfig {
        drop_percent: 15,
        min_delay: 1,
        max_delay: 6,
    };
    for seed in 1..=50 {
        let mut cluster = SimCluster::try_new(seed, 5, faults).expect("valid cluster");
        cluster
            .try_run_ticks(120)
            .expect("raft invariants must hold");
        assert!(
            cluster.current_leader().is_some(),
            "seed {seed} failed to elect a leader"
        );

        for cmd_idx in 0..3 {
            let _ = cluster.submit_command(format!("seed-{seed}-cmd-{cmd_idx}"));
            cluster
                .try_run_ticks(30)
                .expect("raft invariants must hold");
        }

        cluster
            .verify_invariants()
            .expect("cluster invariants must hold");
        let max_committed = cluster
            .nodes()
            .iter()
            .map(RaftNode::commit_index)
            .max()
            .unwrap_or(0);
        assert!(
            max_committed >= 1,
            "seed {seed} should commit at least one entry"
        );
    }
}

#[test]
fn split_vote_recovers_in_subsequent_term() {
    // 4 عقد مع ترشّح متزامن لعقدتين ينقسم فيها التصويت ثم يتعافى في دورة لاحقة
    let faults = FaultConfig {
        drop_percent: 0,
        min_delay: 1,
        max_delay: 2,
    };
    let mut cluster = SimCluster::try_new(42, 4, faults).expect("valid cluster");
    cluster.trigger_simultaneous_elections(&[nid(0), nid(1)]);
    cluster
        .try_run_ticks(150)
        .expect("raft invariants must hold");

    let leader = cluster
        .current_leader()
        .expect("cluster must recover from split vote and elect a leader");
    assert!(
        cluster.node(leader).unwrap().current_term() >= 1,
        "elected leader must have a valid term"
    );
    cluster
        .verify_invariants()
        .expect("cluster invariants must hold");
}

#[test]
fn partition_heal_stale_leader_fencing_and_step_down() {
    let faults = FaultConfig {
        drop_percent: 0,
        min_delay: 1,
        max_delay: 2,
    };
    let mut cluster = SimCluster::try_new(7, 5, faults).expect("valid cluster");
    cluster
        .try_run_ticks(80)
        .expect("raft invariants must hold");

    let old_leader = cluster.current_leader().expect("initial leader");
    let old_term = cluster.node(old_leader).unwrap().current_term();
    assert!(cluster.submit_command("before-partition").is_some());
    cluster
        .try_run_ticks(30)
        .expect("raft invariants must hold");

    // عزل القائد القديم في أقلية {old_leader} مقابل أغلبية من 4 عقد
    let majority: Vec<NodeId> = (0..5).map(nid).filter(|&id| id != old_leader).collect();
    cluster.partition(&[old_leader], &majority);

    // القائد المعزول لا يستطيع تأكيد تسييج القراءة (ReadIndex) لغياب النصاب
    let fence_round = cluster
        .begin_read_fence(old_leader)
        .expect("stale leader still thinks it is leader before heal");
    cluster
        .try_run_ticks(90)
        .expect("raft invariants must hold");
    assert!(
        !cluster.is_read_fence_confirmed(old_leader, fence_round),
        "partitioned stale leader must NOT confirm linearizable read fence"
    );

    // الأغلبية تنتخب قائدًا جديدًا في دورة أعلى وتلتزم بأمر جديد
    let new_leader = majority
        .iter()
        .copied()
        .find(|&id| cluster.node(id).unwrap().role() == Role::Leader)
        .expect("majority partition must elect a new leader");
    assert_ne!(new_leader, old_leader);
    assert!(cluster.node(new_leader).unwrap().current_term() > old_term);

    // إرسال أمر للقائد الجديد وتأكيد تسييج القراءة عليه
    let new_fence = cluster
        .begin_read_fence(new_leader)
        .expect("new leader can start read fence");
    assert!(cluster.submit_command("during-partition").is_some());
    cluster
        .try_run_ticks(40)
        .expect("raft invariants must hold");
    assert!(
        cluster.is_read_fence_confirmed(new_leader, new_fence),
        "majority leader must confirm linearizable read fence"
    );

    // التئام الانقسام: القائد القديم يتنازل تلقائيًا ويلحق بسجل الأغلبية
    cluster.heal_partitions();
    cluster
        .try_run_ticks(60)
        .expect("raft invariants must hold");

    assert_eq!(cluster.node(old_leader).unwrap().role(), Role::Follower);
    assert!(
        cluster.node(old_leader).unwrap().current_term()
            >= cluster.node(new_leader).unwrap().current_term()
    );
    assert_eq!(
        cluster.node(old_leader).unwrap().applied(),
        cluster.node(new_leader).unwrap().applied()
    );
    cluster
        .verify_invariants()
        .expect("cluster invariants must hold");
}

#[test]
fn identical_seeds_produce_bit_for_bit_identical_traces() {
    let faults = FaultConfig {
        drop_percent: 20,
        min_delay: 1,
        max_delay: 7,
    };
    let run_once = |seed: u64| {
        let mut c = SimCluster::try_new(seed, 5, faults).expect("valid cluster");
        c.try_run_ticks(70).expect("raft invariants must hold");
        let _ = c.submit_command("tx-1");
        c.partition(&[nid(0), nid(1)], &[nid(2), nid(3), nid(4)]);
        c.try_run_ticks(70).expect("raft invariants must hold");
        let _ = c.submit_command("tx-2");
        c.heal_partitions();
        c.try_run_ticks(70).expect("raft invariants must hold");
        (c.trace().to_vec(), c.network_stats())
    };

    let (trace_a, stats_a) = run_once(2026);
    let (trace_b, stats_b) = run_once(2026);
    assert!(!trace_a.is_empty());
    assert_eq!(trace_a, trace_b);
    assert_eq!(stats_a, stats_b);
}

#[test]
fn request_vote_rejects_candidate_with_stale_log() {
    let clock = SimClock::new();
    let mut rng = SimRng::new(99);
    let mut net = SimNetwork::try_new(
        99,
        FaultConfig {
            drop_percent: 0,
            min_delay: 1,
            max_delay: 1,
        },
    )
    .expect("valid network");
    let mut trace = Vec::new();

    let mut voter = RaftNode::try_new(nid(1), 3, &clock, &mut rng).expect("valid node");
    // إيصال المصوّت إلى الدورة 2 مع مدخل سجل عبر AppendEntries شرعي بدل تعديل الحقول مباشرةً
    voter.handle_rpc(
        nid(2),
        Rpc::AppendEntries {
            term: 2,
            leader_id: nid(2),
            prev_log_index: 0,
            prev_log_term: 0,
            entries: Arc::from([LogEntry::command(2, "committed-op")]),
            leader_commit: 0,
            read_round: 0,
        },
        &clock,
        &mut rng,
        &mut net,
        &mut trace,
    );
    assert_eq!(voter.current_term(), 2);
    assert_eq!(voter.last_log_index(), 1);
    assert_eq!(voter.last_log_term(), 2);

    // مرشح بدورة أعلى (3) لكن سجله فارغ (أقدم من سجل المصوّت)
    voter.handle_rpc(
        nid(0),
        Rpc::RequestVote(RequestVote {
            term: 3,
            candidate_id: nid(0),
            last_log_index: 0,
            last_log_term: 0,
        }),
        &clock,
        &mut rng,
        &mut net,
        &mut trace,
    );

    assert_eq!(voter.current_term(), 3);
    assert_eq!(
        voter.voted_for(),
        None,
        "voter must reject stale-log candidate"
    );
}

#[test]
fn seed_5_stale_suffix_partition_heal_preserves_state_machine_safety() {
    let faults = FaultConfig {
        drop_percent: 10,
        min_delay: 1,
        max_delay: 5,
    };
    let mut cluster = SimCluster::try_new(5, 5, faults).expect("valid cluster");
    cluster
        .try_run_ticks(60)
        .expect("raft invariants must hold");

    let old_leader = cluster.current_leader().expect("seed 5 initial leader");
    let old_term = cluster.node(old_leader).unwrap().current_term();
    let majority: Vec<NodeId> = (0..5).map(nid).filter(|&id| id != old_leader).collect();

    // عزل القائد القديم وإلحاق أمر متقادم غير ملتزَم به في سجله بعد مدخل No-Op للانتخاب
    cluster.partition(&[old_leader], &majority);
    let expected_stale_idx = cluster.node(old_leader).unwrap().last_log_index() + 1;
    assert!(
        expected_stale_idx >= 2,
        "initial leader must have appended a no-op entry at index 1"
    );
    let (submitted_to, stale_idx) = cluster
        .submit_command("T1:STALE")
        .expect("isolated old leader accepts uncommitted stale entry");
    assert_eq!(submitted_to, old_leader);
    assert_eq!(stale_idx, expected_stale_idx);

    // الأغلبية تنتخب قائدًا جديدًا في دورة أعلى وتلتزم بمدخل No-Op ثم بالأمر الحقيقي T2:REAL
    cluster
        .try_run_ticks(80)
        .expect("raft invariants must hold");
    let new_leader = majority
        .iter()
        .copied()
        .find(|&id| cluster.node(id).unwrap().role() == Role::Leader)
        .expect("majority must elect a new leader");
    assert_ne!(new_leader, old_leader);
    assert!(cluster.node(new_leader).unwrap().current_term() > old_term);

    let (real_leader, real_idx) = cluster
        .submit_command("T2:REAL")
        .expect("majority leader accepts real entry");
    assert_eq!(real_leader, new_leader);
    assert!(real_idx >= 2);
    cluster
        .try_run_ticks(60)
        .expect("raft invariants must hold");
    assert!(
        cluster.node(new_leader).unwrap().commit_index() >= real_idx,
        "majority leader must commit T2:REAL before partition heal"
    );

    // التئام الانقسام: يجب ألا ينهار State Machine Safety ويجب أن يتطابق القائد القديم مع الأغلبية
    cluster.heal_partitions();
    cluster
        .try_run_ticks(80)
        .expect("raft invariants must hold");

    cluster
        .verify_invariants()
        .expect("cluster invariants must hold");
    assert_eq!(cluster.node(old_leader).unwrap().role(), Role::Follower);
    assert_eq!(
        cluster.node(old_leader).unwrap().applied(),
        cluster.node(new_leader).unwrap().applied()
    );
    assert_eq!(
        cluster.node(old_leader).unwrap().applied_commands(),
        vec!["T2:REAL"]
    );
}

#[test]
fn post_failover_idle_leader_confirms_read_via_noop_without_client_write() {
    let faults = FaultConfig {
        drop_percent: 0,
        min_delay: 1,
        max_delay: 2,
    };
    let mut cluster = SimCluster::try_new(11, 5, faults).expect("valid cluster");
    cluster
        .try_run_ticks(80)
        .expect("raft invariants must hold");

    let old_leader = cluster.current_leader().expect("initial leader");
    let old_term = cluster.node(old_leader).unwrap().current_term();
    assert!(cluster.submit_command("set x=1").is_some());
    cluster
        .try_run_ticks(30)
        .expect("raft invariants must hold");

    // عزل القائد القديم لانتخاب قائد جديد في الأغلبية دون أي كتابة عميل جديدة
    let majority: Vec<NodeId> = (0..5).map(nid).filter(|&id| id != old_leader).collect();
    cluster.partition(&[old_leader], &majority);
    cluster
        .try_run_ticks(90)
        .expect("raft invariants must hold");

    let new_leader = majority
        .iter()
        .copied()
        .find(|&id| cluster.node(id).unwrap().role() == Role::Leader)
        .expect("majority must elect a new leader");
    assert_ne!(new_leader, old_leader);
    assert!(cluster.node(new_leader).unwrap().current_term() > old_term);

    // القائد الجديد يؤكد القراءة الخطّية عبر مدخل No-Op التلقائي دون انتظار كتابة عميل
    let round = cluster
        .begin_read_fence(new_leader)
        .expect("idle new leader starts read fence");
    cluster
        .try_run_ticks(20)
        .expect("raft invariants must hold");

    assert!(
        cluster.is_read_fence_confirmed(new_leader, round),
        "newly elected leader must confirm linearizable read via no-op on an idle cluster"
    );
    assert_eq!(
        cluster.node(new_leader).unwrap().applied_commands(),
        vec!["set x=1"]
    );
    cluster
        .verify_invariants()
        .expect("cluster invariants must hold");
}

#[test]
fn forced_election_on_leader_with_confirmed_read_fence_preserves_invariants() {
    let faults = FaultConfig {
        drop_percent: 0,
        min_delay: 1,
        max_delay: 2,
    };
    let mut cluster = SimCluster::try_new(7, 5, faults).expect("valid cluster");
    cluster
        .try_run_ticks(80)
        .expect("raft invariants must hold");

    let leader = cluster.current_leader().expect("initial leader");
    let round = cluster
        .begin_read_fence(leader)
        .expect("active leader starts read fence");
    cluster
        .try_run_ticks(20)
        .expect("raft invariants must hold");
    assert!(
        cluster.is_read_fence_confirmed(leader, round),
        "active leader must confirm read fence before forced election"
    );

    cluster.trigger_simultaneous_elections(&[leader]);

    let candidate = cluster.node(leader).unwrap();
    assert_eq!(candidate.role(), Role::Candidate);
    assert_eq!(candidate.read_confirmed_term(), 0);
    assert_eq!(candidate.read_index(), 0);
    assert_eq!(candidate.heartbeat_deadline(), None);
    assert!(!cluster.is_read_fence_confirmed(leader, round));

    cluster
        .verify_invariants()
        .expect("cluster invariants must hold");
    cluster
        .try_run_ticks(40)
        .expect("raft invariants must hold");
    cluster
        .verify_invariants()
        .expect("cluster invariants must hold");
}
