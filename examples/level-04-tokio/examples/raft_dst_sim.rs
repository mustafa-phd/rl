//! مثال قابل للتشغيل لمحاكاة **Raft + DST** الحتمية ببذرة ثابتة مع حقن الأعطال
//! (إسقاط حزم، تأخير/إعادة ترتيب، انقسام شبكة، تسييج القراءة، ثم التئام الانقسام).

use level_04_tokio::raft_dst::{FaultConfig, NodeId, Role, SimCluster};

fn main() {
    let seed = 2026;
    let faults = FaultConfig {
        drop_percent: 10,
        min_delay: 1,
        max_delay: 5,
    };

    let mut cluster = SimCluster::new(seed, 5, faults);
    cluster.run_ticks(90);

    let initial_leader = cluster
        .current_leader()
        .expect("cluster should elect an initial leader");
    assert!(cluster.submit_command("set x=1").is_some());
    cluster.run_ticks(40);

    // عزل القائد الأول في أقلية والتحقق من رفض تسييج القراءة الخطّية (ReadIndex)
    let majority: Vec<NodeId> = (0..5).filter(|&id| id != initial_leader).collect();
    cluster.partition(&[initial_leader], &majority);
    let stale_fence = cluster
        .begin_read_fence(initial_leader)
        .expect("initial leader starts read fence before noticing partition");

    cluster.run_ticks(90);
    assert!(
        !cluster.is_read_fence_confirmed(initial_leader, stale_fence),
        "stale partitioned leader must not confirm linearizable read"
    );

    assert!(cluster.submit_command("set x=2").is_some());
    cluster.run_ticks(40);

    // التئام الانقسام وتنازل القائد القديم وتقارب السجلات
    cluster.heal_partitions();
    cluster.run_ticks(60);
    cluster.verify_invariants();

    assert_eq!(cluster.nodes()[&initial_leader].role, Role::Follower);
    let stats = cluster.network_stats();
    let final_leader = cluster.current_leader().expect("final leader");
    let leader_node = &cluster.nodes()[&final_leader];
    let committed_log_entries = leader_node.applied.len();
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
}
