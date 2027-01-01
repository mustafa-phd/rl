#[allow(unused_imports)]
use super::*;

#[test]
fn raft_node_try_new_rejects_invalid_cluster_size_and_node_id() {
    let (clock, mut rng, _, _) = test_sim_env(17);

    assert_eq!(
        RaftNode::try_new(nid(0), 0, &clock, &mut rng).unwrap_err(),
        SimConfigError::InvalidNodeCount {
            node_count: 0,
            min_nodes: 1,
            max_nodes: NodeSet::MAX_NODES,
        }
    );
    assert_eq!(
        RaftNode::try_new(nid(0), NodeSet::MAX_NODES + 1, &clock, &mut rng).unwrap_err(),
        SimConfigError::InvalidNodeCount {
            node_count: NodeSet::MAX_NODES + 1,
            min_nodes: 1,
            max_nodes: NodeSet::MAX_NODES,
        }
    );
    assert_eq!(
        RaftNode::try_new(nid(3), 3, &clock, &mut rng).unwrap_err(),
        SimConfigError::NodeIdOutOfRange {
            node: nid(3),
            cluster_size: 3,
        }
    );

    let boundary = RaftNode::try_new(
        nid(NodeSet::MAX_NODES - 1),
        NodeSet::MAX_NODES,
        &clock,
        &mut rng,
    )
    .expect("boundary node id must be accepted");
    assert_eq!(boundary.id(), nid(NodeSet::MAX_NODES - 1));
    assert_eq!(boundary.cluster_size, NodeSet::MAX_NODES);
}

#[test]
fn append_entries_empty_heartbeat_does_not_commit_or_ack_stale_suffix() {
    let (mut clock, mut rng, mut net, mut trace) = test_sim_env(101);

    let mut follower = RaftNode::try_new(nid(1), 3, &clock, &mut rng).expect("valid node");
    follower.current_term = CheckedMonotonicCounter::new(1);
    follower.log.push_back(LogEntry::command(1, "T1:STALE"));

    // نبضة فارغة من قائد دورة أحدث مع leader_commit=1 يجب ألا تلتزم بلاحقة متقادمة غير مؤكَّدة
    follower.handle_rpc(
        nid(0),
        Rpc::AppendEntries {
            term: 2,
            leader_id: nid(0),
            prev_log_index: 0,
            prev_log_term: 0,
            entries: Arc::from([]),
            leader_commit: 1,
            read_round: 0,
        },
        &clock,
        &mut rng,
        &mut net,
        &mut trace,
    );

    assert_eq!(follower.current_term(), 2);
    assert_eq!(
        follower.commit_index, 0,
        "empty heartbeat must never commit an unverified stale suffix"
    );
    assert!(follower.applied.is_empty());
    assert_eq!(follower.log.len(), 1);

    clock.advance(1);
    net.set_now(clock.now());
    let replies = drain_ready(&mut net, clock.now());
    assert_eq!(replies.len(), 1);
    assert_eq!(
        replies[0].rpc,
        Rpc::AppendEntriesReply {
            term: 2,
            success: true,
            match_index: 0,
            read_round: 0,
        },
        "empty heartbeat reply must report last_new_index (0), not last_log_index (1)"
    );

    // عند وصول المدخل الحقيقي المتعارض للدورة 2 يُحذف المتقادم ويُلتزم بالجديد
    follower.handle_rpc(
        nid(0),
        Rpc::AppendEntries {
            term: 2,
            leader_id: nid(0),
            prev_log_index: 0,
            prev_log_term: 0,
            entries: Arc::from([LogEntry::command(2, "T2:REAL")]),
            leader_commit: 1,
            read_round: 0,
        },
        &clock,
        &mut rng,
        &mut net,
        &mut trace,
    );

    assert_eq!(follower.commit_index, 1);
    assert_eq!(follower.applied, vec![LogEntry::command(2, "T2:REAL")]);
    clock.advance(1);
    net.set_now(clock.now());
    let replies = drain_ready(&mut net, clock.now());
    assert_eq!(replies.len(), 1);
    assert_eq!(
        replies[0].rpc,
        Rpc::AppendEntriesReply {
            term: 2,
            success: true,
            match_index: 1,
            read_round: 0,
        }
    );
}

#[test]
fn append_entries_reordered_heartbeat_preserves_log_and_commit_index() {
    let (mut clock, mut rng, mut net, mut trace) = test_sim_env(202);

    let mut follower = RaftNode::try_new(nid(1), 3, &clock, &mut rng).expect("valid node");
    follower.current_term = CheckedMonotonicCounter::new(2);

    let expected = [LogEntry::command(2, "cmd-1"), LogEntry::command(2, "cmd-2")];

    // استلام رسائل أحدث أولًا والالتزام حتى الفهرس 2
    follower.handle_rpc(
        nid(0),
        Rpc::AppendEntries {
            term: 2,
            leader_id: nid(0),
            prev_log_index: 0,
            prev_log_term: 0,
            entries: Arc::from(&expected[..]),
            leader_commit: 2,
            read_round: 0,
        },
        &clock,
        &mut rng,
        &mut net,
        &mut trace,
    );
    assert!(follower.log.iter().eq(expected.iter()));
    assert_eq!(follower.commit_index, 2);
    assert_eq!(follower.applied.len(), 2);

    clock.advance(1);
    net.set_now(clock.now());
    let _ = drain_ready(&mut net, clock.now());

    // وصول نبضة فارغة متأخرة (معاد ترتيبها) حتى مع leader_commit أعلى من commit_index
    follower.handle_rpc(
        nid(0),
        Rpc::AppendEntries {
            term: 2,
            leader_id: nid(0),
            prev_log_index: 0,
            prev_log_term: 0,
            entries: Arc::from([]),
            leader_commit: 3,
            read_round: 0,
        },
        &clock,
        &mut rng,
        &mut net,
        &mut trace,
    );
    assert!(
        follower.log.iter().eq(expected.iter()),
        "reordered empty heartbeat must not truncate replicated entries"
    );
    assert_eq!(
        follower.commit_index, 2,
        "commit_index must remain monotonic on reordered empty heartbeat"
    );
    assert_eq!(follower.applied.len(), 2);

    clock.advance(1);
    net.set_now(clock.now());
    let replies = drain_ready(&mut net, clock.now());
    assert_eq!(replies.len(), 1);
    assert_eq!(
        replies[0].rpc,
        Rpc::AppendEntriesReply {
            term: 2,
            success: true,
            match_index: 0,
            read_round: 0,
        }
    );

    // وصول AppendEntries متأخرة ببادئة أقصر من نفس الدورة لا يحذف المداخل اللاحقة
    follower.handle_rpc(
        nid(0),
        Rpc::AppendEntries {
            term: 2,
            leader_id: nid(0),
            prev_log_index: 0,
            prev_log_term: 0,
            entries: Arc::from(&expected[..1]),
            leader_commit: 1,
            read_round: 0,
        },
        &clock,
        &mut rng,
        &mut net,
        &mut trace,
    );
    assert!(follower.log.iter().eq(expected.iter()));
    assert_eq!(follower.commit_index, 2);
    clock.advance(1);
    net.set_now(clock.now());
    let replies = drain_ready(&mut net, clock.now());
    assert_eq!(replies.len(), 1);
    assert_eq!(
        replies[0].rpc,
        Rpc::AppendEntriesReply {
            term: 2,
            success: true,
            match_index: 1,
            read_round: 0,
        }
    );
}

#[test]
fn bug_a_new_leader_rejects_read_fence_before_current_term_noop_commits() {
    let (mut clock, mut rng, mut net, mut trace) = test_sim_env(301);

    // قائد منتخب حديثًا في الدورة 2 يملك مدخلًا من الدورة 1 ("set x=1") غير ملتزَم محليًا بعد
    let mut leader = RaftNode::try_new(nid(1), 3, &clock, &mut rng).expect("valid node");
    leader.current_term = CheckedMonotonicCounter::new(2);
    leader.log.push_back(LogEntry::command(1, "set x=1"));
    leader.become_leader(&clock, &mut net, &mut trace);

    assert_eq!(leader.log.len(), 2);
    assert!(leader.log[1].is_noop());
    assert_eq!(leader.log[1].term, 2);
    assert_eq!(leader.commit_index, 0);
    assert!(!leader.has_committed_in_current_term());

    let round = leader
        .begin_read_fence(&clock, &mut net)
        .expect("leader can start read fence");

    // رد نبضة ناجح من تابع في الدورة 2 دون نسخ مدخل No-Op بعد (match_index=0) لا يجوز أن يؤكد القراءة
    leader.handle_rpc(
        nid(2),
        Rpc::AppendEntriesReply {
            term: 2,
            success: true,
            match_index: 0,
            read_round: round,
        },
        &clock,
        &mut rng,
        &mut net,
        &mut trace,
    );
    assert!(
        !leader.is_read_fence_confirmed(round),
        "Bug A: term-2 leader must NOT confirm read before committing its term-2 no-op"
    );
    assert!(leader.applied_commands().is_empty());

    // بمجرد نسخ مدخل No-Op للدورة 2 على نصاب يُلتزَم بـ "set x=1" ومدخل `No-Op` وتُؤكَّد القراءة
    clock.advance(1);
    leader.handle_rpc(
        nid(2),
        Rpc::AppendEntriesReply {
            term: 2,
            success: true,
            match_index: 2,
            read_round: round,
        },
        &clock,
        &mut rng,
        &mut net,
        &mut trace,
    );
    assert!(leader.has_committed_in_current_term());
    assert_eq!(leader.commit_index, 2);
    assert_eq!(leader.last_applied, 2);
    assert_eq!(leader.applied_commands(), vec!["set x=1"]);
    assert!(
        leader.is_read_fence_confirmed(round),
        "term-2 leader must confirm read once term-2 no-op commits and applies prior entries"
    );
}
