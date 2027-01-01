use super::super::*;
use super::{SimCluster, trigger_node_election};

fn replicate_once(
    leader: &mut RaftNode<InMemoryStorage>,
    follower: &mut RaftNode<InMemoryStorage>,
) -> (bool, usize) {
    let args = leader
        .build_append_entries(follower.id())
        .expect("القائد يجب أن يبني رسالة AppendEntries للتابع");
    let reply = follower.handle_append_entries(args);
    let summary = (reply.success, reply.match_index);
    leader.handle_append_entries_reply(follower.id(), reply);
    summary
}

#[test]
fn raft_leader_does_not_commit_previous_term_entry_before_current_term_quorum() {
    let mut node0 = RaftNode::recover(0, 3, InMemoryStorage::new());
    let mut node1 = RaftNode::recover(1, 3, InMemoryStorage::new());
    let mut node2 = RaftNode::recover(2, 3, InMemoryStorage::new());

    // 1) انتخاب العقدة 0 قائدًا في الدورة 1 واقتراح قيد غير منسوخ بعد
    let rpcs_t1 = trigger_node_election(&mut node0, 1);
    assert_eq!(rpcs_t1.len(), 2);
    let (_, vote_args_t1) = rpcs_t1
        .into_iter()
        .next()
        .expect("يجب وجود طلب تصويت للتابع الأول في الدورة 1");
    let vote_t1 = node1.handle_request_vote(vote_args_t1);
    assert!(vote_t1.vote_granted);
    assert!(node0.handle_request_vote_reply(1, vote_t1));
    assert_eq!(node0.role(), Role::Leader);
    assert_eq!(node0.current_term(), 1);

    assert_eq!(node0.propose(101), Ok(1));
    assert_eq!(node0.term_at(1), Some(1));
    assert_eq!(node0.commit_index(), 0);

    // 2) تعطّل العقدة 0 واستعادتها ثم انتخابها مجددًا في الدورة 2 مع بقاء القيد 1 غير مُلتزَم به
    let storage0 = node0.into_storage();
    let mut node0 = RaftNode::recover(0, 3, storage0);
    assert_eq!(node0.role(), Role::Follower);
    assert_eq!(node0.current_term(), 1);
    assert_eq!(node0.commit_index(), 0);
    assert_eq!(
        node0.entry_at(1),
        Some(&LogEntry {
            term: 1,
            command: 101,
        })
    );

    let rpcs_t2 = trigger_node_election(&mut node0, 2);
    assert_eq!(rpcs_t2.len(), 2);
    let (_, vote_args_t2) = rpcs_t2
        .into_iter()
        .next()
        .expect("يجب وجود طلب تصويت للتابع الأول في الدورة 2");
    let vote_t2 = node1.handle_request_vote(vote_args_t2);
    assert!(vote_t2.vote_granted);
    assert!(node0.handle_request_vote_reply(1, vote_t2));
    assert_eq!(node0.role(), Role::Leader);
    assert_eq!(node0.current_term(), 2);
    assert_eq!(node0.commit_index(), 0);

    // 3) نسخ القيد من الدورة السابقة (term 1) إلى الأغلبية (node1 ثم node2):
    //    وفق قاعدة Figure 8 (§5.4.2) لا يجوز رفع commit_index قبل التزام قيد من الدورة الحالية (term 2)
    let mut synced_node1 = false;
    for _ in 0..4 {
        let (success, match_index) = replicate_once(&mut node0, &mut node1);
        if success && match_index == 1 {
            synced_node1 = true;
            break;
        }
    }
    assert!(
        synced_node1,
        "يجب نسخ القيد 1 من الدورة السابقة إلى التابع 1"
    );
    assert_eq!(
        node1.entry_at(1),
        Some(&LogEntry {
            term: 1,
            command: 101,
        })
    );
    assert_eq!(
        node0.commit_index(),
        0,
        "Figure 8: لا يجوز التزام قيد من دورة سابقة حتى بعد نسخه إلى أغلبية العقد"
    );

    let mut synced_node2 = false;
    for _ in 0..4 {
        let (success, match_index) = replicate_once(&mut node0, &mut node2);
        if success && match_index == 1 {
            synced_node2 = true;
            break;
        }
    }
    assert!(
        synced_node2,
        "يجب نسخ القيد 1 من الدورة السابقة إلى التابع 2"
    );
    assert_eq!(
        node0.commit_index(),
        0,
        "Figure 8: يبقى commit_index صفرًا حتى لو نُسخ القيد القديم إلى جميع العقد"
    );

    // 4) اقتراح قيد في الدورة الحالية (term 2) ونسخه إلى أغلبية العقد يُلتزم بالقيدين معًا
    assert_eq!(node0.propose(202), Ok(2));
    assert_eq!(node0.term_at(2), Some(2));
    assert_eq!(node0.commit_index(), 0);

    let (success_t2, match_index_t2) = replicate_once(&mut node0, &mut node1);
    assert!(success_t2);
    assert_eq!(match_index_t2, 2);
    assert_eq!(
        node0.commit_index(),
        2,
        "بمجرد بلوغ قيد من الدورة الحالية نصاب الأغلبية يجب التزام القيدين 1 و 2 معًا"
    );

    // 5) ردود قديمة أو مكررة بـ match_index أصغر لا يجوز أن تُرجِع commit_index للخلف
    node0.handle_append_entries_reply(
        1,
        AppendEntriesReply {
            term: 2,
            success: true,
            match_index: 1,
        },
    );
    node0.handle_append_entries_reply(
        2,
        AppendEntriesReply {
            term: 2,
            success: true,
            match_index: 1,
        },
    );
    assert_eq!(
        node0.commit_index(),
        2,
        "لا يجوز أن يتراجع commit_index عند وصول ردود متأخرة أو مكررة لقيد من دورة أقدم"
    );
}

#[test]
fn raft_single_node_elects_immediately_and_commits_proposals() {
    // 1) اختبار RaftNode مباشرةً بعنقود من عقدة واحدة (cluster_size == 1)
    let mut node = RaftNode::recover(0, 1, InMemoryStorage::new());
    assert_eq!(node.id(), 0);
    assert_eq!(node.cluster_size(), 1);
    assert_eq!(node.majority(), 1);
    assert_eq!(node.role(), Role::Follower);
    assert_eq!(node.current_term(), 0);
    assert_eq!(node.voted_for(), None);
    assert_eq!(node.commit_index(), 0);
    assert_eq!(
        node.propose(999),
        Err(RaftError::NotLeader),
        "لا يجوز قبول propose قبل أن تصبح العقدة Leader"
    );
    assert_eq!(node.build_append_entries(0), None);

    let rpcs = trigger_node_election(&mut node, 3);
    assert!(
        rpcs.is_empty(),
        "عنقود العقدة الواحدة لا يُرسل طلبات RequestVote لأي أقران"
    );
    assert_eq!(
        node.role(),
        Role::Leader,
        "يجب ترقية عقدة وحيدة مباشرةً إلى Leader عند start_election"
    );
    assert_eq!(node.current_term(), 1);
    assert_eq!(node.voted_for(), Some(0));
    let saves_after_election = node.storage().save_count();
    assert!(
        saves_after_election >= 1,
        "يجب حفظ الحالة الدائمة في storage عند بدء الانتخاب"
    );
    assert_eq!(
        node.build_append_entries(0),
        None,
        "build_append_entries(self.id) يجب أن يعيد None"
    );
    assert_eq!(
        node.build_append_entries(1),
        None,
        "build_append_entries لقرين خارج النطاق يجب أن يعيد None"
    );

    assert_eq!(node.propose(42), Ok(1));
    assert_eq!(
        node.commit_index(),
        1,
        "في عنقود العقدة الواحدة يجب أن يتقدّم commit_index فورًا عند propose"
    );
    assert_eq!(
        node.entry_at(1),
        Some(&LogEntry {
            term: 1,
            command: 42,
        })
    );
    assert!(
        node.storage().save_count() > saves_after_election,
        "يجب حفظ الحالة الدائمة عند إلحاق أمر جديد في propose"
    );

    assert_eq!(node.propose(84), Ok(2));
    assert_eq!(
        node.commit_index(),
        2,
        "يجب أن يتقدّم commit_index فورًا إلى 2 في الاقتراح الثاني"
    );
    assert_eq!(
        node.entry_at(2),
        Some(&LogEntry {
            term: 1,
            command: 84,
        })
    );
    assert_eq!(node.build_append_entries(0), None);
    assert_eq!(node.build_append_entries(1), None);

    // 2) اختبار SimCluster بعنقود من عقدة واحدة لتغطية فرع single-node election
    let mut sim = SimCluster::new(1, 42);
    assert_eq!(sim.propose_on_any_leader(), None);

    sim.trigger_election(0, false);
    assert!(sim.in_flight.is_empty());
    assert_eq!(sim.leaders_by_term.get(&1), Some(&0));
    assert_eq!(sim.nodes[0].as_ref().unwrap().role(), Role::Leader);

    sim.broadcast_append_entries(false);
    assert!(sim.in_flight.is_empty());

    assert_eq!(sim.propose_on_any_leader(), Some((0, 1)));
    sim.check_invariants(42, 1);
    assert_eq!(sim.nodes[0].as_ref().unwrap().commit_index(), 1);
    assert_eq!(
        sim.committed_history.get(&1),
        Some(&LogEntry {
            term: 1,
            command: 1,
        })
    );

    assert_eq!(sim.propose_on_any_leader(), Some((0, 2)));
    sim.check_invariants(42, 2);
    assert_eq!(sim.nodes[0].as_ref().unwrap().commit_index(), 2);
    assert_eq!(
        sim.committed_history.get(&2),
        Some(&LogEntry {
            term: 1,
            command: 2,
        })
    );
}
