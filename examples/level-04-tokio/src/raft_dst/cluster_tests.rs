use super::*;

fn converged_three_node_cluster(seed: u64) -> (SimCluster, NodeId) {
    let faults = FaultConfig {
        drop_percent: 0,
        min_delay: 1,
        max_delay: 2,
    };
    let mut cluster = SimCluster::try_new(seed, 3, faults).expect("valid 3-node cluster");
    cluster.run_ticks(90);
    let initial_leader = cluster.current_leader().expect("initial leader");
    assert!(cluster.submit_command("committed-op").is_some());
    cluster.run_ticks(30);
    cluster.verify_invariants().expect("cluster must be valid");
    (cluster, initial_leader)
}

#[test]
fn verify_invariants_returns_typed_error_for_leader_completeness() {
    let (mut cluster, initial_leader) = converged_three_node_cluster(77);

    let committed_term = cluster.node(initial_leader).unwrap().current_term();
    let rogue_leader = (0..3)
        .map(NodeId::new)
        .find(|&id| id != initial_leader)
        .expect("peer");
    let node = cluster
        .nodes
        .get_mut(rogue_leader.get())
        .expect("rogue node");
    node.force_leader_for_test(committed_term + 1);
    node.clear_state_for_invariant_test();

    assert!(matches!(
        cluster.verify_invariants(),
        Err(InvariantViolation::LeaderCompleteness {
            leader,
            leader_term,
            ..
        }) if leader == rogue_leader && leader_term == committed_term + 1
    ));
}

#[test]
fn verify_invariants_returns_typed_errors_for_all_safety_violations() {
    // 1) ElectionSafety
    {
        let (mut cluster, initial_leader) = converged_three_node_cluster(78);
        let term = cluster.node(initial_leader).unwrap().current_term();
        let peer = (0..3)
            .map(NodeId::new)
            .find(|&id| id != initial_leader)
            .unwrap();
        cluster.nodes[peer.get()].force_leader_for_test(term);
        assert!(matches!(
            cluster.verify_invariants(),
            Err(InvariantViolation::ElectionSafety { term: t, .. }) if t == term
        ));
    }

    // 2) SnapshotTermMismatch
    {
        let (mut cluster, initial_leader) = converged_three_node_cluster(79);
        let compact_at = cluster.node(initial_leader).unwrap().last_applied();
        for raw in 0..3 {
            assert!(cluster.compact_node_log(NodeId::new(raw), compact_at));
        }
        let original_term = cluster.nodes[1].snapshot_term();
        cluster.nodes[1].corrupt_snapshot_term_for_test(original_term + 99);
        assert!(matches!(
            cluster.verify_invariants(),
            Err(InvariantViolation::SnapshotTermMismatch { index, .. }) if index == compact_at
        ));
    }

    // 3) LogMatching
    {
        let (mut cluster, _) = converged_three_node_cluster(80);
        let same_term = cluster.nodes[0].log()[0].term;
        cluster.nodes[1].corrupt_log_entry_for_test(0, LogEntry::command(same_term, "forged"));
        assert!(matches!(
            cluster.verify_invariants(),
            Err(InvariantViolation::LogMatching { index: 1, .. })
        ));
    }

    // 4) StateMachineSafety
    {
        let (mut cluster, _) = converged_three_node_cluster(81);
        let bogus = cluster.nodes[0].last_log_index() + 5;
        cluster.nodes[0].corrupt_commit_index_for_test(bogus);
        assert!(matches!(
            cluster.verify_invariants(),
            Err(InvariantViolation::StateMachineSafety { node, .. }) if node == NodeId::new(0)
        ));
    }

    // 5) ReadIndexLinearizability
    {
        let (mut cluster, initial_leader) = converged_three_node_cluster(82);
        let bad_term = cluster.node(initial_leader).unwrap().current_term() + 7;
        cluster.nodes[initial_leader.get()].corrupt_read_fence_for_test(1, bad_term, 1);
        assert!(matches!(
            cluster.verify_invariants(),
            Err(InvariantViolation::ReadIndexLinearizability { leader, .. })
                if leader == initial_leader
        ));
    }
}

#[test]
fn try_run_ticks_returns_election_safety_error_without_panicking() {
    let (mut cluster, initial_leader) = converged_three_node_cluster(83);
    let term = cluster.node(initial_leader).unwrap().current_term();
    let peer = (0..3)
        .map(NodeId::new)
        .find(|&id| id != initial_leader)
        .expect("peer node");

    cluster.nodes[peer.get()].force_leader_for_test(term);

    let err = cluster
        .try_run_ticks(1)
        .expect_err("try_run_ticks must return typed ElectionSafety error without panicking");
    assert_eq!(
        err,
        InvariantViolation::ElectionSafety {
            term,
            first_leader: initial_leader,
            second_leader: peer,
        }
    );
}

#[test]
fn sim_cluster_try_new_rejects_invalid_node_counts_and_faults() {
    let valid_faults = FaultConfig::default();
    assert_eq!(
        SimCluster::try_new(1, 2, valid_faults).unwrap_err(),
        SimConfigError::InvalidNodeCount {
            node_count: 2,
            min_nodes: SimCluster::MIN_NODES,
            max_nodes: NodeSet::MAX_NODES,
        }
    );
    assert_eq!(
        SimCluster::try_new(1, NodeSet::MAX_NODES + 1, valid_faults).unwrap_err(),
        SimConfigError::InvalidNodeCount {
            node_count: NodeSet::MAX_NODES + 1,
            min_nodes: SimCluster::MIN_NODES,
            max_nodes: NodeSet::MAX_NODES,
        }
    );
    assert_eq!(
        SimCluster::try_new(
            1,
            3,
            FaultConfig {
                drop_percent: 0,
                min_delay: 0,
                max_delay: 2,
            },
        )
        .unwrap_err(),
        SimConfigError::InvalidDelayBounds {
            min_delay: 0,
            max_delay: 2,
        }
    );
    assert_eq!(
        SimCluster::try_new(
            1,
            3,
            FaultConfig {
                drop_percent: 105,
                min_delay: 1,
                max_delay: 2,
            },
        )
        .unwrap_err(),
        SimConfigError::InvalidDropPercent { drop_percent: 105 }
    );
}
