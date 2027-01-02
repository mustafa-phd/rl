#[allow(unused_imports)]
use super::*;

#[test]
fn prevote_prevents_partitioned_follower_from_disrupting_healthy_leader() {
    let faults = FaultConfig {
        drop_percent: 0,
        min_delay: 1,
        max_delay: 2,
    };
    let mut cluster = SimCluster::try_new(77, 5, faults).expect("valid cluster");
    cluster
        .try_run_ticks(90)
        .expect("raft invariants must hold");

    let leader = cluster.current_leader().expect("initial leader");
    let stable_term = cluster.node(leader).unwrap().current_term();
    let isolated_follower = (0..5)
        .map(nid)
        .find(|&id| id != leader)
        .expect("a follower");
    let healthy_majority: Vec<NodeId> = (0..5)
        .map(nid)
        .filter(|&id| id != isolated_follower)
        .collect();

    assert!(cluster.submit_command("steady-1").is_some());
    cluster
        .try_run_ticks(30)
        .expect("raft invariants must hold");

    // عزل تابع واحد لمدة تتجاوز عدة مهل انتخابية
    cluster.partition(&[isolated_follower], &healthy_majority);
    cluster
        .try_run_ticks(120)
        .expect("raft invariants must hold");

    // التابع المعزول يدخل Role::PreCandidate ولا يرفع دورته current_term إطلاقًا
    let isolated = cluster.node(isolated_follower).unwrap();
    assert_eq!(
        isolated.role(),
        Role::PreCandidate,
        "isolated follower should remain in PreCandidate without starting a disruptive election"
    );
    assert_eq!(
        isolated.current_term(),
        stable_term,
        "Pre-Vote must prevent isolated follower from inflating current_term"
    );
    assert_eq!(cluster.current_leader(), Some(leader));
    assert_eq!(cluster.node(leader).unwrap().current_term(), stable_term);

    // التئام الانقسام: الأقران يرفضون PreVoteRequest لأن القائد حي ضمن ELECTION_TIMEOUT_MIN
    cluster.heal_partitions();
    cluster
        .try_run_ticks(60)
        .expect("raft invariants must hold");

    assert_eq!(
        cluster.current_leader(),
        Some(leader),
        "healthy leader must NOT step down after partitioned follower rejoins"
    );
    assert_eq!(
        cluster.node(leader).unwrap().current_term(),
        stable_term,
        "healthy leader term must remain unchanged after partition heal"
    );
    assert_eq!(
        cluster.node(isolated_follower).unwrap().role(),
        Role::Follower
    );
    cluster
        .verify_invariants()
        .expect("cluster invariants must hold");
}

#[test]
fn install_snapshot_catches_up_partitioned_follower_after_compaction() {
    let faults = FaultConfig {
        drop_percent: 5,
        min_delay: 1,
        max_delay: 3,
    };
    let mut cluster = SimCluster::try_new(909, 5, faults).expect("valid cluster");
    cluster
        .try_run_ticks(90)
        .expect("raft invariants must hold");

    let leader = cluster.current_leader().expect("initial leader");
    let lagging_follower = (0..5)
        .map(nid)
        .find(|&id| id != leader)
        .expect("a follower");
    let majority: Vec<NodeId> = (0..5)
        .map(nid)
        .filter(|&id| id != lagging_follower)
        .collect();

    // عزل التابع ثم الالتزام بعدة أوامر على الأغلبية وضغط سجل القائد
    cluster.partition(&[lagging_follower], &majority);
    for i in 1..=6 {
        assert!(cluster.submit_command(format!("snap-cmd-{i}")).is_some());
        cluster
            .try_run_ticks(20)
            .expect("raft invariants must hold");
    }

    let compact_target = cluster.node(leader).unwrap().last_applied();
    assert!(
        compact_target >= 6,
        "leader should have applied at least 6 entries before compaction"
    );
    assert!(
        cluster.compact_node_log(leader, compact_target),
        "leader log compaction must succeed"
    );
    assert_eq!(
        cluster.node(leader).unwrap().snapshot_index(),
        compact_target
    );
    assert!(
        cluster.node(leader).unwrap().log().is_empty(),
        "compacted entries must be drained from leader log"
    );

    // كتابة أمر إضافي بعد الضغط لاختبار مزيج InstallSnapshot ثم AppendEntries
    assert!(cluster.submit_command("after-snapshot").is_some());
    cluster
        .try_run_ticks(30)
        .expect("raft invariants must hold");

    // التئام الانقسام: القائد يرسل InstallSnapshot لأن next_index <= snapshot_index
    cluster.heal_partitions();
    cluster
        .try_run_ticks(120)
        .expect("raft invariants must hold");
    cluster
        .verify_invariants()
        .expect("cluster invariants must hold");

    let follower_node = cluster.node(lagging_follower).unwrap();
    let leader_node = cluster.node(leader).unwrap();
    assert!(
        follower_node.snapshot_index() >= compact_target,
        "lagging follower must install snapshot up to at least {compact_target}, got {}",
        follower_node.snapshot_index()
    );
    assert_eq!(follower_node.applied(), leader_node.applied());
    assert_eq!(
        follower_node.applied_commands(),
        vec![
            "snap-cmd-1",
            "snap-cmd-2",
            "snap-cmd-3",
            "snap-cmd-4",
            "snap-cmd-5",
            "snap-cmd-6",
            "after-snapshot",
        ]
    );
    assert!(
        cluster.trace().iter().any(|ev| matches!(
            ev,
            TraceEvent::SnapshotInstalled { node, .. } if *node == lagging_follower
        )),
        "trace must record SnapshotInstalled for the lagging follower"
    );
}

#[test]
fn rng_gen_range_inclusive_handles_u64_max_bounds_and_matches_gen_range() {
    // Non-overflowing inputs match gen_range(low, high + 1) bit-for-bit with identical draws
    let mut rng_a = SimRng::new(12345);
    let mut rng_b = SimRng::new(12345);
    for _ in 0..64 {
        assert_eq!(
            rng_a.gen_range_inclusive(1, 5),
            rng_b.gen_range(1, 6),
            "gen_range_inclusive must match gen_range(low, high + 1)"
        );
    }

    // Full u64 range [0, u64::MAX] must not overflow and returns the exact raw draw
    let mut raw_rng = SimRng::new(999);
    let mut incl_rng = SimRng::new(999);
    for _ in 0..16 {
        assert_eq!(
            incl_rng.gen_range_inclusive(0, u64::MAX),
            raw_rng.next_u64()
        );
    }

    // Boundary ranges touching u64::MAX
    let mut rng = SimRng::new(2026);
    assert_eq!(rng.gen_range_inclusive(u64::MAX, u64::MAX), u64::MAX);
    let mut saw_low = false;
    let mut saw_high = false;
    for _ in 0..64 {
        let v = rng.gen_range_inclusive(u64::MAX - 1, u64::MAX);
        assert!(v == u64::MAX - 1 || v == u64::MAX);
        if v == u64::MAX - 1 {
            saw_low = true;
        } else {
            saw_high = true;
        }
        let wide = rng.gen_range_inclusive(1, u64::MAX);
        assert!(wide >= 1);
    }
    assert!(saw_low && saw_high);
}

#[test]
#[should_panic(expected = "gen_range_inclusive requires low <= high")]
fn rng_gen_range_inclusive_panics_when_low_exceeds_high() {
    let mut rng = SimRng::new(1);
    let _ = rng.gen_range_inclusive(10, 9);
}

#[test]
fn public_consensus_scalar_types_implement_copy() {
    use level_04_tokio::bft_dst::{EquivocationEvidence, Vote};
    use level_04_tokio::dst_primitives::SplitMix64;
    use rl_test_utils::assert_copy;

    assert_copy::<SplitMix64>();
    assert_copy::<NodeSet>();
    assert_copy::<NodeId>();
    assert_copy::<PreVoteRequest>();
    assert_copy::<RequestVote>();
    assert_copy::<ReplicaId>();
    assert_copy::<View>();
    assert_copy::<BlockId>();
    assert_copy::<Vote>();
    assert_copy::<SignerSet>();
    assert_copy::<QuorumCertificate>();
    assert_copy::<EquivocationEvidence>();
    assert_copy::<BftError>();
}

#[test]
fn fallible_raft_and_bft_constructors_and_equivocation_apis_return_typed_errors() {
    let clock = SimClock::new();
    let mut rng = SimRng::new(777);

    assert_eq!(
        RaftNode::try_new(nid(0), 0, &clock, &mut rng).unwrap_err(),
        SimConfigError::InvalidNodeCount {
            node_count: 0,
            min_nodes: 1,
            max_nodes: NodeSet::MAX_NODES,
        }
    );
    assert_eq!(
        RaftNode::try_new(nid(5), 5, &clock, &mut rng).unwrap_err(),
        SimConfigError::NodeIdOutOfRange {
            node: nid(5),
            cluster_size: 5,
        }
    );

    let r = ReplicaId::new;
    assert_eq!(
        QuorumCertificate::try_new(
            View::new(1),
            Phase::Prepare,
            BlockId::new(1),
            SignerSet::try_from([r(0), r(1)]).unwrap(),
            3,
            4,
        ),
        Err(BftError::InsufficientQuorum {
            actual: 2,
            required: 3,
        })
    );
    assert_eq!(
        QuorumCertificate::try_new(
            View::new(1),
            Phase::Prepare,
            BlockId::new(1),
            SignerSet::try_from([r(0), r(1), r(4)]).unwrap(),
            3,
            4,
        ),
        Err(BftError::SignerOutOfRange { node_count: 4 })
    );

    let mut bft =
        BftCluster::try_with_standard_quorum(4, BTreeSet::from([r(3)])).expect("valid cluster");
    assert_eq!(
        bft.run_equivocating_view(
            View::new(1),
            BlockId::new(0xAA),
            BlockId::new(0xAA),
            &[r(0), r(1)],
            &[r(2)],
        ),
        Err(BftError::IdenticalEquivocationBlocks {
            block_id: BlockId::new(0xAA),
        })
    );
    let prop_a = Proposal {
        view: View::new(1),
        block_id: BlockId::new(0xAA),
        payload: Arc::from("a"),
        justify_qc: None,
    };
    let prop_b = Proposal {
        view: View::new(2),
        block_id: BlockId::new(0xBB),
        payload: Arc::from("b"),
        justify_qc: None,
    };
    assert_eq!(
        bft.run_equivocating_proposals(&prop_a, &prop_b, &[r(0), r(1)], &[r(2)]),
        Err(BftError::MismatchedProposalViews {
            view_a: View::new(1),
            view_b: View::new(2),
        })
    );
}

#[test]
fn multi_seed_compaction_and_install_snapshot_preserve_invariants_and_determinism() {
    let faults = FaultConfig {
        drop_percent: 10,
        min_delay: 1,
        max_delay: 5,
    };

    let run_scenario = |seed: u64| {
        let mut cluster = SimCluster::try_new(seed, 5, faults).expect("valid cluster");
        cluster
            .try_run_ticks(110)
            .expect("raft invariants must hold");

        let leader = cluster
            .current_leader()
            .expect("cluster should elect an initial leader");
        let lagging = (0..5)
            .map(nid)
            .find(|&id| id != leader)
            .expect("lagging follower");
        let majority: Vec<NodeId> = (0..5).map(nid).filter(|&id| id != lagging).collect();

        cluster.partition(&[lagging], &majority);
        for i in 1..=5 {
            let _ = cluster.submit_command(format!("seed-{seed}-op-{i}"));
            cluster
                .try_run_ticks(20)
                .expect("raft invariants must hold");
        }

        if let Some(active_leader) = cluster.current_leader() {
            let compact_at = cluster.node(active_leader).unwrap().last_applied();
            if compact_at > cluster.node(active_leader).unwrap().snapshot_index() {
                assert!(cluster.compact_node_log(active_leader, compact_at));
            }
            let _ = cluster.submit_command(format!("seed-{seed}-post-compact"));
            cluster
                .try_run_ticks(25)
                .expect("raft invariants must hold");
        }

        cluster.heal_partitions();
        cluster
            .try_run_ticks(110)
            .expect("raft invariants must hold");
        cluster
            .verify_invariants()
            .expect("cluster invariants must hold");

        (cluster.trace().to_vec(), cluster.network_stats())
    };

    for seed in 1..=15 {
        let (trace_a, stats_a) = run_scenario(seed);
        let (trace_b, stats_b) = run_scenario(seed);
        assert_eq!(
            trace_a, trace_b,
            "seed {seed} compaction/snapshot trace must be bit-for-bit deterministic"
        );
        assert_eq!(
            stats_a, stats_b,
            "seed {seed} compaction/snapshot network stats must be bit-for-bit deterministic"
        );
    }
}
