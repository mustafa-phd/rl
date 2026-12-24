use super::*;
use crate::raft_dst::sim_kernel::{
    FaultConfig, ScheduledEvent, SimClock, SimConfigError, SimNetwork, SimRng,
};

const fn nid(raw: usize) -> NodeId {
    NodeId::new(raw)
}

fn drain_ready(net: &mut SimNetwork, now: u64) -> Vec<ScheduledEvent> {
    let mut out = Vec::new();
    net.drain_ready_into(now, &mut out);
    out
}

fn leader_state(node: &RaftNode) -> &LeaderState {
    match &node.role_state {
        RoleState::Leader(leader) => leader,
        other => panic!("expected Leader state, got {other:?}"),
    }
}

fn leader_state_mut(node: &mut RaftNode) -> &mut LeaderState {
    match &mut node.role_state {
        RoleState::Leader(leader) => leader,
        other => panic!("expected Leader state, got {other:?}"),
    }
}

fn test_sim_env(seed: u64) -> (SimClock, SimRng, SimNetwork, Vec<TraceEvent>) {
    let clock = SimClock::new();
    let rng = SimRng::new(seed);
    let net = SimNetwork::try_new(
        seed,
        FaultConfig {
            drop_percent: 0,
            min_delay: 1,
            max_delay: 1,
        },
    )
    .expect("valid network");
    (clock, rng, net, Vec::new())
}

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
    follower.current_term = 1;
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

    assert_eq!(follower.current_term, 2);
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
    follower.current_term = 2;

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
    leader.current_term = 2;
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

    // بمجرد نسخ مدخل No-Op للدورة 2 على نصاب يُلتزَم بـ "set x=1" والـ No-Op وتُؤكَّد القراءة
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

#[test]
fn bug_b_reelected_leader_rejects_stale_read_round_across_terms() {
    let (mut clock, mut rng, mut net, mut trace) = test_sim_env(302);

    // العقدة 0 تصبح قائدًا في الدورة 1 وتلتزم بمدخل No-Op وتؤكد جولة القراءة 1
    let mut node = RaftNode::try_new(nid(0), 3, &clock, &mut rng).expect("valid node");
    node.current_term = 1;
    node.become_leader(&clock, &mut net, &mut trace);
    let round_t1 = node
        .begin_read_fence(&clock, &mut net)
        .expect("term-1 leader starts read fence");
    assert_eq!(round_t1, 1);

    node.handle_rpc(
        nid(1),
        Rpc::AppendEntriesReply {
            term: 1,
            success: true,
            match_index: 1,
            read_round: round_t1,
        },
        &clock,
        &mut rng,
        &mut net,
        &mut trace,
    );
    assert!(node.is_read_fence_confirmed(1));

    // تتنازل العقدة في الدورة 2 ثم يُعاد انتخابها قائدًا في الدورة 3
    clock.advance(1);
    node.step_down(2, &clock, &mut rng, &mut trace);
    assert!(!node.is_read_fence_confirmed(1));

    node.current_term = 3;
    node.become_leader(&clock, &mut net, &mut trace);
    // حتى بعد التزام No-Op للدورة 3، يجب أن تبقى جولة الدورة 1 مرفوضة حتى يؤكد نصاب الدورة 3 جولة جديدة
    node.handle_rpc(
        nid(1),
        Rpc::AppendEntriesReply {
            term: 3,
            success: true,
            match_index: node.last_log_index(),
            read_round: 0,
        },
        &clock,
        &mut rng,
        &mut net,
        &mut trace,
    );
    assert!(node.has_committed_in_current_term());
    assert!(
        !node.is_read_fence_confirmed(1),
        "Bug B: re-elected term-3 leader must NOT confirm stale read_round=1 from term 1"
    );

    let round_t3 = node
        .begin_read_fence(&clock, &mut net)
        .expect("term-3 leader starts new read fence");
    assert!(!node.is_read_fence_confirmed(round_t3));

    node.handle_rpc(
        nid(1),
        Rpc::AppendEntriesReply {
            term: 3,
            success: true,
            match_index: node.last_log_index(),
            read_round: round_t3,
        },
        &clock,
        &mut rng,
        &mut net,
        &mut trace,
    );
    assert!(
        node.is_read_fence_confirmed(round_t3),
        "term-3 leader must confirm read once a term-3 quorum acknowledges the new round"
    );
}

#[test]
fn stale_failed_append_entries_reply_does_not_regress_next_index_below_match_index_plus_one() {
    let (clock, mut rng, mut net, mut trace) = test_sim_env(404);

    let mut node = RaftNode::try_new(nid(0), 3, &clock, &mut rng).expect("valid node");
    node.current_term = 1;
    node.become_leader(&clock, &mut net, &mut trace);
    assert_eq!(
        node.append_client_command("cmd-1".to_string(), &clock, &mut net),
        Some(2)
    );
    assert_eq!(
        node.append_client_command("cmd-2".to_string(), &clock, &mut net),
        Some(3)
    );

    // Acknowledge up to index 3 for peer 1 -> match_index = 3, next_index = 4
    node.handle_rpc(
        nid(1),
        Rpc::AppendEntriesReply {
            term: 1,
            success: true,
            match_index: 3,
            read_round: 0,
        },
        &clock,
        &mut rng,
        &mut net,
        &mut trace,
    );
    assert_eq!(leader_state(&node).match_index[1], 3);
    assert_eq!(leader_state(&node).next_index[1], 4);

    // Deliver a stale reordered failure for peer 1 in the same term
    node.handle_rpc(
        nid(1),
        Rpc::AppendEntriesReply {
            term: 1,
            success: false,
            match_index: 0,
            read_round: 0,
        },
        &clock,
        &mut rng,
        &mut net,
        &mut trace,
    );
    assert_eq!(leader_state(&node).match_index[1], 3);
    assert_eq!(
        leader_state(&node).next_index[1],
        4,
        "stale failed AppendEntriesReply must not regress next_index below match_index + 1"
    );

    // Peer 2 has match_index == 0 and should still backtrack down to index 1
    leader_state_mut(&mut node).next_index[2] = 3;
    node.handle_rpc(
        nid(2),
        Rpc::AppendEntriesReply {
            term: 1,
            success: false,
            match_index: 0,
            read_round: 0,
        },
        &clock,
        &mut rng,
        &mut net,
        &mut trace,
    );
    assert_eq!(leader_state(&node).next_index[2], 2);
    node.handle_rpc(
        nid(2),
        Rpc::AppendEntriesReply {
            term: 1,
            success: false,
            match_index: 0,
            read_round: 0,
        },
        &clock,
        &mut rng,
        &mut net,
        &mut trace,
    );
    assert_eq!(leader_state(&node).next_index[2], 1);
    node.handle_rpc(
        nid(2),
        Rpc::AppendEntriesReply {
            term: 1,
            success: false,
            match_index: 0,
            read_round: 0,
        },
        &clock,
        &mut rng,
        &mut net,
        &mut trace,
    );
    assert_eq!(leader_state(&node).next_index[2], 1);
}

#[test]
fn stale_prevote_response_from_earlier_next_term_is_ignored() {
    let (clock, mut rng, mut net, mut trace) = test_sim_env(9091);

    // التحقق أولًا من أن معالج PreVoteRequest يُعيد صدى next_term داخل PreVoteResponse
    let mut peer = RaftNode::try_new(nid(1), 3, &clock, &mut rng).expect("valid node");
    peer.current_term = 1;
    peer.handle_rpc(
        nid(0),
        Rpc::PreVoteRequest(PreVoteRequest {
            next_term: 2,
            candidate_id: nid(0),
            last_log_index: 0,
            last_log_term: 0,
        }),
        &clock,
        &mut rng,
        &mut net,
        &mut trace,
    );
    let echoed = drain_ready(&mut net, 1);
    assert_eq!(echoed.len(), 1);
    assert_eq!(
        echoed[0].rpc,
        Rpc::PreVoteResponse {
            term: 1,
            next_term: 2,
            vote_granted: true,
        }
    );

    // العقدة 0 تقدّمت إلى الدورة 2 وتبدأ تصويتًا مسبقًا للدورة التالية (next_term = 3)
    let mut node = RaftNode::try_new(nid(0), 3, &clock, &mut rng).expect("valid node");
    node.current_term = 2;
    node.start_pre_vote(&clock, &mut rng, &mut net, &mut trace);
    assert_eq!(node.role(), Role::PreCandidate);
    assert_eq!(node.current_term, 2);
    assert!(matches!(
        node.role_state,
        RoleState::PreCandidate { pre_votes_received }
            if pre_votes_received == NodeSet::try_from([nid(0)]).unwrap()
    ));

    // وصول رد PreVoteResponse متأخر من جولة أقدم (next_term = 2 != current_term + 1)
    node.handle_rpc(
        nid(1),
        Rpc::PreVoteResponse {
            term: 1,
            next_term: 2,
            vote_granted: true,
        },
        &clock,
        &mut rng,
        &mut net,
        &mut trace,
    );
    assert_eq!(
        node.role(),
        Role::PreCandidate,
        "stale PreVoteResponse with earlier next_term must not start an election"
    );
    assert_eq!(
        node.current_term, 2,
        "stale PreVoteResponse must not increment current_term"
    );
    assert!(
        matches!(
            node.role_state,
            RoleState::PreCandidate { pre_votes_received }
                if pre_votes_received == NodeSet::try_from([nid(0)]).unwrap()
        ),
        "stale PreVoteResponse must not insert sender into pre_votes_received"
    );

    // وصول رد PreVoteResponse مطابق لـ next_term == current_term + 1 يُكمل النصاب ويبدأ الانتخاب
    node.handle_rpc(
        nid(2),
        Rpc::PreVoteResponse {
            term: 2,
            next_term: 3,
            vote_granted: true,
        },
        &clock,
        &mut rng,
        &mut net,
        &mut trace,
    );
    assert_eq!(node.role(), Role::Candidate);
    assert_eq!(node.current_term, 3);
}

#[test]
fn vote_request_payloads_are_copy_and_raft_types_are_send_sync() {
    use rl_test_utils::assert_send_sync;
    fn assert_copy<T: Copy>() {}

    assert_copy::<NodeId>();
    assert_copy::<PreVoteRequest>();
    assert_copy::<RequestVote>();
    assert_send_sync::<NodeId>();
    assert_send_sync::<PreVoteRequest>();
    assert_send_sync::<RequestVote>();
    assert_send_sync::<LogEntry>();
    assert_send_sync::<Rpc>();
    assert_send_sync::<RaftNode>();
}

#[test]
fn broadcast_shares_arc_suffix_slices_and_snapshots_across_peers() {
    let (clock, mut rng, mut net, mut trace) = test_sim_env(505);

    let mut leader = RaftNode::try_new(nid(0), 4, &clock, &mut rng).expect("valid node");
    leader.current_term = 1;
    leader.become_leader(&clock, &mut net, &mut trace);
    let _ = drain_ready(&mut net, 1);

    // أضف أمرًا وتحقّق أن جميع الأقران عند نفس next_index يشاركون شريحة Arc<[LogEntry]> نفسها
    assert_eq!(
        leader.append_client_command("shared-cmd", &clock, &mut net),
        Some(2)
    );
    let sent = drain_ready(&mut net, 1);
    assert_eq!(sent.len(), 3);

    let mut slices = Vec::new();
    for ev in &sent {
        if let Rpc::AppendEntries { entries, .. } = &ev.rpc {
            slices.push(Arc::clone(entries));
        } else {
            panic!("expected AppendEntries RPC");
        }
    }
    assert!(Arc::ptr_eq(&slices[0], &slices[1]));
    assert!(Arc::ptr_eq(&slices[0], &slices[2]));

    // استنساخ LogEntry يشارك Arc<str> نفسه دون نسخ بايتات السلسلة
    let entry_a = LogEntry::command(1, "zero-copy-cmd");
    let entry_b = entry_a.clone();
    match (&entry_a.payload, &entry_b.payload) {
        (LogPayload::Command(a), LogPayload::Command(b)) => assert!(Arc::ptr_eq(a, b)),
        _ => panic!("expected Command payload"),
    }

    // عند ضغط السجل وبث InstallSnapshot، يشارك الأقران المتأخرون لقطة Arc<[LogEntry]> نفسها
    leader.commit_index = 2;
    leader.apply_committed(&clock, &mut trace);
    assert!(leader.compact_log(2));
    {
        let st = leader_state_mut(&mut leader);
        st.next_index[1] = 1;
        st.next_index[2] = 1;
        st.next_index[3] = 3;
    }
    leader.broadcast_append_entries(&clock, &mut net);

    let snap_msgs = drain_ready(&mut net, 1);
    assert_eq!(snap_msgs.len(), 3);
    let mut snapshots = Vec::new();
    for ev in &snap_msgs {
        if let Rpc::InstallSnapshot { snapshot_data, .. } = &ev.rpc {
            snapshots.push(Arc::clone(snapshot_data));
        }
    }
    assert_eq!(snapshots.len(), 2);
    assert!(Arc::ptr_eq(&snapshots[0], &leader.snapshot_data));
    assert!(Arc::ptr_eq(&snapshots[1], &leader.snapshot_data));
}
