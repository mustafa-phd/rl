#[allow(unused_imports)]
use super::*;

#[test]
fn bug_b_reelected_leader_rejects_stale_read_round_across_terms() {
    let (mut clock, mut rng, mut net, mut trace) = test_sim_env(302);

    // العقدة 0 تصبح قائدًا في الدورة 1 وتلتزم بمدخل No-Op وتؤكد جولة القراءة 1
    let mut node = RaftNode::try_new(nid(0), 3, &clock, &mut rng).expect("valid node");
    node.current_term = CheckedMonotonicCounter::new(1);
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

    node.current_term = CheckedMonotonicCounter::new(3);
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

    assert_single_node_read_fence_still_requires_commit_in_current_term();
}

#[test]
fn stale_failed_append_entries_reply_does_not_regress_next_index_below_match_index_plus_one() {
    let (clock, mut rng, mut net, mut trace) = test_sim_env(404);

    let mut node = RaftNode::try_new(nid(0), 3, &clock, &mut rng).expect("valid node");
    node.current_term = CheckedMonotonicCounter::new(1);
    node.become_leader(&clock, &mut net, &mut trace);
    assert_eq!(
        node.append_client_command("cmd-1".to_string(), &clock, &mut net, &mut trace),
        Some(2)
    );
    assert_eq!(
        node.append_client_command("cmd-2".to_string(), &clock, &mut net, &mut trace),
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
    peer.current_term = CheckedMonotonicCounter::new(1);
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
    node.current_term = CheckedMonotonicCounter::new(2);
    node.start_pre_vote(&clock, &mut rng, &mut net, &mut trace);
    assert_eq!(node.role(), Role::PreCandidate);
    assert_eq!(node.current_term(), 2);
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
        node.current_term(),
        2,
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
    assert_eq!(node.current_term(), 3);

    assert_single_node_start_pre_vote_elects_leader_and_commits_noop_immediately();
}

#[test]
fn vote_request_payloads_are_copy_and_raft_types_are_send_sync() {
    use rl_test_utils::{assert_copy, assert_send_sync};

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
    leader.current_term = CheckedMonotonicCounter::new(1);
    leader.become_leader(&clock, &mut net, &mut trace);
    let _ = drain_ready(&mut net, 1);

    // أضف أمرًا وتحقّق أن جميع الأقران عند نفس next_index يشاركون شريحة Arc<[LogEntry]> نفسها
    assert_eq!(
        leader.append_client_command("shared-cmd", &clock, &mut net, &mut trace),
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

    assert_single_node_start_election_commits_noop_commands_and_read_fences_immediately();
}

fn assert_single_node_start_pre_vote_elects_leader_and_commits_noop_immediately() {
    let (mut clock, mut rng, mut net, mut trace) = test_sim_env(701);

    let mut node = RaftNode::try_new(nid(0), 1, &clock, &mut rng).expect("valid 1-node RaftNode");
    assert_eq!(node.quorum(), 1);
    assert_eq!(node.role(), Role::Follower);

    let deadline = node.election_deadline();
    clock.advance(deadline);
    net.set_now(clock.now());
    node.on_tick(&clock, &mut rng, &mut net, &mut trace);

    assert_eq!(node.role(), Role::Leader);
    assert_eq!(node.current_term(), 1);
    assert_eq!(node.voted_for(), Some(nid(0)));
    assert_eq!(node.last_log_index(), 1);
    assert_eq!(node.commit_index(), 1);
    assert_eq!(node.last_applied(), 1);
    assert!(node.has_committed_in_current_term());
    assert!(node.applied()[0].is_noop());
    assert!(node.applied_commands().is_empty());

    clock.advance(1);
    net.set_now(clock.now());
    assert!(
        drain_ready(&mut net, clock.now()).is_empty(),
        "single-node cluster must not emit peer RPCs"
    );

    assert_eq!(
        trace,
        vec![
            TraceEvent::PreVoteStarted {
                tick: deadline,
                node: nid(0),
                next_term: 1,
            },
            TraceEvent::ElectionStarted {
                tick: deadline,
                node: nid(0),
                term: 1,
            },
            TraceEvent::LeaderElected {
                tick: deadline,
                node: nid(0),
                term: 1,
            },
            TraceEvent::Committed {
                tick: deadline,
                node: nid(0),
                index: 1,
                term: 1,
            },
        ]
    );
}

fn assert_single_node_start_election_commits_noop_commands_and_read_fences_immediately() {
    let (mut clock, mut rng, mut net, mut trace) = test_sim_env(702);

    let mut node = RaftNode::try_new(nid(0), 1, &clock, &mut rng).expect("valid 1-node RaftNode");
    assert_eq!(
        node.append_client_command("rejected-while-follower", &clock, &mut net, &mut trace),
        None
    );
    assert_eq!(node.begin_read_fence(&clock, &mut net), None);

    clock.advance(5);
    node.start_election(&clock, &mut rng, &mut net, &mut trace);
    assert_eq!(node.role(), Role::Leader);
    assert_eq!(node.current_term(), 1);
    assert_eq!(node.commit_index(), 1);
    assert_eq!(node.last_applied(), 1);
    assert!(node.has_committed_in_current_term());

    clock.advance(1);
    assert_eq!(
        node.append_client_command("set k=1", &clock, &mut net, &mut trace),
        Some(2)
    );
    assert_eq!(node.commit_index(), 2);
    assert_eq!(node.last_applied(), 2);
    assert_eq!(node.applied_commands(), vec!["set k=1"]);

    clock.advance(1);
    assert_eq!(
        node.append_client_command("set k=2", &clock, &mut net, &mut trace),
        Some(3)
    );
    assert_eq!(node.commit_index(), 3);
    assert_eq!(node.last_applied(), 3);
    assert_eq!(node.applied_commands(), vec!["set k=1", "set k=2"]);

    let round1 = node
        .begin_read_fence(&clock, &mut net)
        .expect("single-node leader starts read fence");
    assert_eq!(round1, 1);
    assert!(node.is_read_fence_confirmed(round1));
    assert_eq!(node.read_index(), 3);
    assert_eq!(node.read_confirmed_term(), 1);

    let round2 = node
        .begin_read_fence(&clock, &mut net)
        .expect("single-node leader starts second read fence");
    assert_eq!(round2, 2);
    assert!(node.is_read_fence_confirmed(round2));

    assert_eq!(
        trace,
        vec![
            TraceEvent::ElectionStarted {
                tick: 5,
                node: nid(0),
                term: 1,
            },
            TraceEvent::LeaderElected {
                tick: 5,
                node: nid(0),
                term: 1,
            },
            TraceEvent::Committed {
                tick: 5,
                node: nid(0),
                index: 1,
                term: 1,
            },
            TraceEvent::Committed {
                tick: 6,
                node: nid(0),
                index: 2,
                term: 1,
            },
            TraceEvent::Committed {
                tick: 7,
                node: nid(0),
                index: 3,
                term: 1,
            },
        ]
    );
}

fn assert_single_node_read_fence_still_requires_commit_in_current_term() {
    let (clock, mut rng, mut net, _trace) = test_sim_env(703);

    let mut node = RaftNode::try_new(nid(0), 1, &clock, &mut rng).expect("valid 1-node RaftNode");
    node.force_leader_for_test(2);
    assert!(!node.has_committed_in_current_term());

    let round = node
        .begin_read_fence(&clock, &mut net)
        .expect("leader starts read fence");
    assert!(
        !node.is_read_fence_confirmed(round),
        "single-node leader must not confirm ReadIndex before committing in current term"
    );
}

#[test]
fn non_member_vote_replies_cannot_increment_term_or_form_quorum() {
    let (clock, mut rng, mut net, mut trace) = test_sim_env(9092);
    let mut node = RaftNode::try_new(nid(0), 3, &clock, &mut rng).expect("valid node");
    node.current_term = CheckedMonotonicCounter::new(2);
    node.start_pre_vote(&clock, &mut rng, &mut net, &mut trace);
    assert_eq!(node.role(), Role::PreCandidate);

    for foreign in [nid(3), nid(9)] {
        for (term, vote_granted) in [(99, false), (2, true)] {
            let rpc = Rpc::PreVoteResponse {
                term,
                next_term: 3,
                vote_granted,
            };
            node.handle_rpc(foreign, rpc, &clock, &mut rng, &mut net, &mut trace);
        }
    }
    assert_eq!(node.role(), Role::PreCandidate);
    assert_eq!(node.current_term(), 2);
    assert!(matches!(
        node.role_state,
        RoleState::PreCandidate { pre_votes_received }
            if pre_votes_received == NodeSet::try_from([nid(0)]).unwrap()
    ));

    let valid_pre = Rpc::PreVoteResponse {
        term: 2,
        next_term: 3,
        vote_granted: true,
    };
    node.handle_rpc(nid(1), valid_pre, &clock, &mut rng, &mut net, &mut trace);
    assert_eq!(node.role(), Role::Candidate);
    assert_eq!(node.current_term(), 3);

    for foreign in [nid(3), nid(9)] {
        for (term, vote_granted) in [(100, false), (3, true)] {
            let rpc = Rpc::RequestVoteReply { term, vote_granted };
            node.handle_rpc(foreign, rpc, &clock, &mut rng, &mut net, &mut trace);
        }
    }
    assert_eq!(node.role(), Role::Candidate);
    assert_eq!(node.current_term(), 3);
    assert!(matches!(
        node.role_state,
        RoleState::Candidate { votes_received }
            if votes_received == NodeSet::try_from([nid(0)]).unwrap()
    ));

    let valid_vote = Rpc::RequestVoteReply {
        term: 3,
        vote_granted: true,
    };
    node.handle_rpc(nid(2), valid_vote, &clock, &mut rng, &mut net, &mut trace);
    assert_eq!(node.role(), Role::Leader);
    assert_eq!(node.current_term(), 3);
}
