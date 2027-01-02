//! مثال قابل للتشغيل لمحاكاة **Raft + DST** و**HotStuff BFT** الحتمية ببذرة ثابتة مع حقن الأعطال
//! (إسقاط حزم، تأخير/إعادة ترتيب، انقسام شبكة، تسييج القراءة، حماية `Pre-Vote`، ضغط السجل `InstallSnapshot`، وكشف الازدواجية البيزنطية).

#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use level_04_tokio::bft_dst::{BftCluster, BlockId, ReplicaId, View};
use level_04_tokio::raft_dst::{FaultConfig, NodeId, Role, SimCluster};

fn run_partition_and_read_fence_scenario(seed: u64, faults: FaultConfig) -> (SimCluster, NodeId) {
    let mut cluster = SimCluster::try_new(seed, 5, faults).expect("valid 5-node Raft cluster");
    cluster
        .try_run_ticks(90)
        .expect("raft invariants must hold");

    let initial_leader = cluster
        .current_leader()
        .expect("cluster should elect an initial leader");
    assert!(cluster.submit_command("set x=1").is_some());
    cluster
        .try_run_ticks(40)
        .expect("raft invariants must hold");

    let majority: Vec<NodeId> = (0..5)
        .map(NodeId::new)
        .filter(|&id| id != initial_leader)
        .collect();
    cluster.partition(&[initial_leader], &majority);
    let stale_fence = cluster
        .begin_read_fence(initial_leader)
        .expect("initial leader starts read fence before noticing partition");

    cluster
        .try_run_ticks(90)
        .expect("raft invariants must hold");
    assert!(
        !cluster.is_read_fence_confirmed(initial_leader, stale_fence),
        "stale partitioned leader must not confirm linearizable read"
    );

    assert!(cluster.submit_command("set x=2").is_some());
    cluster
        .try_run_ticks(40)
        .expect("raft invariants must hold");

    cluster.heal_partitions();
    cluster
        .try_run_ticks(60)
        .expect("raft invariants must hold");
    cluster
        .verify_invariants()
        .expect("cluster invariants must hold");

    assert_eq!(cluster.node(initial_leader).unwrap().role(), Role::Follower);
    let stats = cluster.network_stats();
    let final_leader = cluster.current_leader().expect("final leader");
    let leader_node = cluster.node(final_leader).unwrap();
    let committed_log_entries = leader_node.applied().len();
    let applied_commands = leader_node.applied_commands();
    assert_eq!(applied_commands, vec!["set x=1", "set x=2"]);

    println!(
        "Raft DST seed={seed} OK | terms_with_leader={} | final_leader={final_leader} | applied_commands={} | committed_log_entries={committed_log_entries} | rpcs(sent={}, delivered={}, dropped_fault={}, dropped_partition={})",
        cluster.leaders_by_term().len(),
        applied_commands.len(),
        stats.sent,
        stats.delivered,
        stats.dropped_fault,
        stats.dropped_partition,
    );
    (cluster, final_leader)
}

fn run_prevote_isolation_scenario(
    cluster: &mut SimCluster,
    final_leader: NodeId,
) -> (NodeId, Vec<NodeId>) {
    let stable_term = cluster.node(final_leader).unwrap().current_term();
    let isolated_follower = (0..5)
        .map(NodeId::new)
        .find(|&id| id != final_leader)
        .expect("follower");
    let healthy_group: Vec<NodeId> = (0..5)
        .map(NodeId::new)
        .filter(|&id| id != isolated_follower)
        .collect();
    cluster.partition(&[isolated_follower], &healthy_group);
    cluster
        .try_run_ticks(100)
        .expect("raft invariants must hold");
    assert_eq!(
        cluster.node(isolated_follower).unwrap().role(),
        Role::PreCandidate
    );
    assert_eq!(
        cluster.node(isolated_follower).unwrap().current_term(),
        stable_term
    );

    cluster.heal_partitions();
    cluster
        .try_run_ticks(50)
        .expect("raft invariants must hold");
    cluster
        .verify_invariants()
        .expect("cluster invariants must hold");
    assert_eq!(cluster.current_leader(), Some(final_leader));
    assert_eq!(
        cluster.node(final_leader).unwrap().current_term(),
        stable_term
    );
    println!(
        "Pre-Vote OK | isolated_follower={isolated_follower} stayed at term={stable_term} | leader={final_leader} kept leadership"
    );
    (isolated_follower, healthy_group)
}

fn run_install_snapshot_scenario(
    cluster: &mut SimCluster,
    final_leader: NodeId,
    isolated_follower: NodeId,
    healthy_group: &[NodeId],
) {
    cluster.partition(&[isolated_follower], healthy_group);
    for idx in 3..=6 {
        assert!(cluster.submit_command(format!("set x={idx}")).is_some());
        cluster
            .try_run_ticks(20)
            .expect("raft invariants must hold");
    }
    let compact_at = cluster.node(final_leader).unwrap().last_applied();
    assert!(cluster.compact_node_log(final_leader, compact_at));
    assert!(cluster.submit_command("set x=7").is_some());
    cluster
        .try_run_ticks(30)
        .expect("raft invariants must hold");

    cluster.heal_partitions();
    cluster
        .try_run_ticks(120)
        .expect("raft invariants must hold");
    cluster
        .verify_invariants()
        .expect("cluster invariants must hold");
    assert!(cluster.node(isolated_follower).unwrap().snapshot_index() >= compact_at);
    assert_eq!(
        cluster.node(isolated_follower).unwrap().applied_commands(),
        cluster.node(final_leader).unwrap().applied_commands()
    );
    println!(
        "InstallSnapshot OK | compacted_at={compact_at} | follower={isolated_follower} snapshot_index={} | applied_commands={}",
        cluster.node(isolated_follower).unwrap().snapshot_index(),
        cluster
            .node(isolated_follower)
            .unwrap()
            .applied_commands()
            .len(),
    );
}

fn run_hotstuff_bft_scenario() {
    let r = ReplicaId::new;
    let mut safe_bft =
        BftCluster::try_with_standard_quorum(4, BTreeSet::from([r(3)])).expect("valid BFT cluster");
    let safe_out = safe_bft
        .run_equivocating_view(
            View::new(1),
            BlockId::new(0xAA),
            BlockId::new(0xBB),
            &[r(0), r(1)],
            &[r(2)],
        )
        .expect("valid equivocation");
    assert!(safe_out.safety_preserved);
    assert_eq!(safe_out.commit_qcs.len(), 1);
    assert!(safe_bft.detector().flagged_byzantine().contains(&r(3)));

    let mut unsafe_bft = BftCluster::try_with_standard_quorum(4, BTreeSet::from([r(2), r(3)]))
        .expect("valid BFT cluster");
    let unsafe_out = unsafe_bft
        .run_equivocating_view(
            View::new(1),
            BlockId::new(0xAA),
            BlockId::new(0xBB),
            &[r(0)],
            &[r(1)],
        )
        .expect("valid equivocation");
    assert!(!unsafe_out.safety_preserved);
    assert_eq!(unsafe_out.commit_qcs.len(), 2);

    println!(
        "HotStuff BFT OK | safe(n=4,f=1): commit_qcs={} flagged={:?} | unsafe(n=4,f=2): commit_qcs={} safety_preserved={}",
        safe_out.commit_qcs.len(),
        safe_bft.detector().flagged_byzantine(),
        unsafe_out.commit_qcs.len(),
        unsafe_out.safety_preserved,
    );
}

fn main() {
    let seed = 2026;
    let faults = FaultConfig {
        drop_percent: 10,
        min_delay: 1,
        max_delay: 5,
    };

    // 1) انقسام شبكة + رفض تسييج القراءة للقائد القديم + التئام وتقارب
    let (mut cluster, final_leader) = run_partition_and_read_fence_scenario(seed, faults);

    // 2) حماية Pre-Vote: عزل تابع لا يرفع current_term ولا يُزعزع القائد السليم عند الالتئام
    let (isolated_follower, healthy_group) =
        run_prevote_isolation_scenario(&mut cluster, final_leader);

    // 3) ضغط السجل ولقطة الحالة (InstallSnapshot): لحاق تابع معزول بعد اقتطاع سجل القائد
    run_install_snapshot_scenario(
        &mut cluster,
        final_leader,
        isolated_follower,
        &healthy_group,
    );

    // 4) محاكاة HotStuff BFT: أمان مضمون عند f < n/3 وكسر الأمان عند f >= n/3
    run_hotstuff_bft_scenario();
}
