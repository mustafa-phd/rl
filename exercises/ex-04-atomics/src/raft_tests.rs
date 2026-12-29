use super::*;
use crate::consensus::next_splitmix64;

#[derive(Debug, Clone)]
enum Envelope {
    RequestVote {
        from: NodeId,
        to: NodeId,
        args: RequestVoteArgs,
    },
    RequestVoteReply {
        from: NodeId,
        to: NodeId,
        reply: RequestVoteReply,
    },
    AppendEntries {
        from: NodeId,
        to: NodeId,
        args: AppendEntriesArgs,
    },
    AppendEntriesReply {
        from: NodeId,
        to: NodeId,
        reply: AppendEntriesReply,
    },
}

impl Envelope {
    fn endpoints(&self) -> (NodeId, NodeId) {
        match self {
            Self::RequestVote { from, to, .. }
            | Self::RequestVoteReply { from, to, .. }
            | Self::AppendEntries { from, to, .. }
            | Self::AppendEntriesReply { from, to, .. } => (*from, *to),
        }
    }
}

struct SimCluster {
    nodes: Vec<Option<RaftNode<InMemoryStorage>>>,
    crashed_storage: BTreeMap<NodeId, InMemoryStorage>,
    /// المجموعة الشبكية لكل عقدة (`group_a` مقابل `group_b`)؛ تتواصل العقد داخل نفس المجموعة فقط.
    partitions: Vec<u8>,
    in_flight: Vec<Envelope>,
    rng: u64,
    next_command: u64,
    leaders_by_term: BTreeMap<u64, NodeId>,
    committed_history: BTreeMap<u64, LogEntry>,
}

impl SimCluster {
    fn new(cluster_size: usize, seed: u64) -> Self {
        let nodes = (0..cluster_size)
            .map(|id| Some(RaftNode::recover(id, cluster_size, InMemoryStorage::new())))
            .collect();
        Self {
            nodes,
            crashed_storage: BTreeMap::new(),
            partitions: vec![0; cluster_size],
            in_flight: Vec::new(),
            rng: seed,
            next_command: 1,
            leaders_by_term: BTreeMap::new(),
            committed_history: BTreeMap::new(),
        }
    }

    fn record_leader(&mut self, term: u64, leader_id: NodeId, context: &str) {
        if let Some(&existing) = self.leaders_by_term.get(&term) {
            assert_eq!(
                existing, leader_id,
                "{context}: Election Safety violated in term {term}: leaders {existing} and {leader_id}"
            );
        } else {
            self.leaders_by_term.insert(term, leader_id);
        }
    }

    fn cluster_size(&self) -> usize {
        self.nodes.len()
    }

    fn can_communicate(&self, a: NodeId, b: NodeId) -> bool {
        self.partitions[a] == self.partitions[b]
    }

    fn crash_node(&mut self, id: NodeId) {
        if let Some(node) = self.nodes[id].take() {
            self.crashed_storage.insert(id, node.into_storage());
        }
    }

    fn restart_node(&mut self, id: NodeId) {
        if self.nodes[id].is_none()
            && let Some(storage) = self.crashed_storage.remove(&id)
        {
            let size = self.cluster_size();
            self.nodes[id] = Some(RaftNode::recover(id, size, storage));
        }
    }

    fn heal_all(&mut self) {
        self.partitions.fill(0);
        let crashed: Vec<NodeId> = self.crashed_storage.keys().copied().collect();
        for id in crashed {
            self.restart_node(id);
        }
    }

    fn enqueue(&mut self, msg: Envelope, fault_mode: bool) {
        if fault_mode {
            let roll = next_splitmix64(&mut self.rng) % 100;
            if roll < 12 {
                // إسقاط الرسالة (Packet Drop)
                return;
            }
            if roll < 22 {
                // تكرار الرسالة (Packet Duplication)
                self.in_flight.push(msg.clone());
            }
        }
        self.in_flight.push(msg);
    }

    fn trigger_election(&mut self, id: NodeId, fault_mode: bool) {
        let Some(node) = self.nodes[id].as_mut() else {
            return;
        };
        let rpcs = node.start_election();
        if node.role() == Role::Leader {
            let term = node.current_term();
            self.record_leader(term, id, "single-node election");
        }
        for (peer, args) in rpcs {
            self.enqueue(
                Envelope::RequestVote {
                    from: id,
                    to: peer,
                    args,
                },
                fault_mode,
            );
        }
    }

    fn broadcast_append_entries(&mut self, fault_mode: bool) {
        let mut outgoing = Vec::new();
        let size = self.cluster_size();
        for (id, slot) in self.nodes.iter().enumerate() {
            if let Some(node) = slot.as_ref()
                && node.role() == Role::Leader
            {
                for peer in 0..size {
                    if let Some(args) = node.build_append_entries(peer) {
                        outgoing.push(Envelope::AppendEntries {
                            from: id,
                            to: peer,
                            args,
                        });
                    }
                }
            }
        }
        for msg in outgoing {
            self.enqueue(msg, fault_mode);
        }
    }

    fn propose_on_any_leader(&mut self) -> Option<(NodeId, u64)> {
        for id in 0..self.cluster_size() {
            if let Some(node) = self.nodes[id].as_mut()
                && node.role() == Role::Leader
            {
                let cmd = self.next_command;
                self.next_command += 1;
                if let Some(idx) = node.propose(cmd) {
                    return Some((id, idx));
                }
            }
        }
        None
    }

    fn deliver_one(&mut self, fault_mode: bool) {
        if self.in_flight.is_empty() {
            return;
        }
        let idx = if fault_mode {
            (next_splitmix64(&mut self.rng) as usize) % self.in_flight.len()
        } else {
            0
        };
        let msg = self.in_flight.swap_remove(idx);
        let (from, to) = msg.endpoints();
        if !self.can_communicate(from, to) {
            return;
        }
        let Some(target) = self.nodes[to].as_mut() else {
            return;
        };

        match msg {
            Envelope::RequestVote { from, to, args } => {
                let reply = target.handle_request_vote(args);
                self.enqueue(
                    Envelope::RequestVoteReply {
                        from: to,
                        to: from,
                        reply,
                    },
                    fault_mode,
                );
            }
            Envelope::RequestVoteReply { from, to, reply } => {
                let became_leader = target.handle_request_vote_reply(from, reply);
                if became_leader {
                    let term = target.current_term();
                    self.record_leader(term, to, "RequestVoteReply");
                }
            }
            Envelope::AppendEntries { from, to, args } => {
                let reply = target.handle_append_entries(args);
                self.enqueue(
                    Envelope::AppendEntriesReply {
                        from: to,
                        to: from,
                        reply,
                    },
                    fault_mode,
                );
            }
            Envelope::AppendEntriesReply { from, reply, .. } => {
                target.handle_append_entries_reply(from, reply);
            }
        }
    }

    fn check_invariants(&mut self, seed: u64, step: usize) {
        // 1. Election Safety: قائد واحد على الأكثر في كل دورة
        let leaders: Vec<(u64, NodeId)> = self
            .nodes
            .iter()
            .flatten()
            .filter(|n| n.role() == Role::Leader)
            .map(|n| (n.current_term(), n.id()))
            .collect();
        for (term, leader_id) in leaders {
            self.record_leader(term, leader_id, &format!("seed {seed} step {step}"));
        }

        // 2. Log Matching: إذا تطابق الفهرس والدورة بين أي عقدتين فالسجل متطابق حتى ذلك الفهرس
        let logs: Vec<&[LogEntry]> = self.nodes.iter().flatten().map(|n| n.log()).collect();
        for i in 0..logs.len() {
            for j in (i + 1)..logs.len() {
                let common = logs[i].len().min(logs[j].len());
                for k in (0..common).rev() {
                    if logs[i][k].term == logs[j][k].term {
                        assert_eq!(
                            logs[i][..=k],
                            logs[j][..=k],
                            "seed {seed} step {step}: Log Matching violated at index {}",
                            k + 1
                        );
                        break;
                    }
                }
            }
        }

        // 3. State Machine Safety: أي قيد مُلتزَم به عند فهرس `idx` يجب أن يطابق التاريخ المُلتزَم به أبدًا
        for node in self.nodes.iter().flatten() {
            assert!(
                node.commit_index() <= node.last_log_index(),
                "seed {seed} step {step}: node {} commit_index {} > last_log_index {}",
                node.id(),
                node.commit_index(),
                node.last_log_index()
            );
            for idx in 1..=node.commit_index() {
                let entry = node
                    .entry_at(idx)
                    .expect("committed index must exist in log");
                if let Some(prev) = self.committed_history.get(&idx) {
                    assert_eq!(
                        prev, entry,
                        "seed {seed} step {step}: State Machine Safety violated at index {idx}"
                    );
                } else {
                    self.committed_history.insert(idx, *entry);
                }
            }
        }
    }
}

#[test]
fn raft_persistence_prevents_double_vote_across_crash_and_restart() {
    let mut node = RaftNode::recover(0, 3, InMemoryStorage::new());
    let reply1 = node.handle_request_vote(RequestVoteArgs {
        term: 3,
        candidate_id: 1,
        last_log_index: 0,
        last_log_term: 0,
    });
    assert!(reply1.vote_granted);
    assert_eq!(reply1.term, 3);
    assert!(
        node.storage().save_count() >= 1,
        "يجب استدعاء save_state قبل منح الصوت"
    );

    // محاكاة تعطّل العقدة وإعادة تشغيلها من التخزين الدائم
    let storage = node.into_storage();
    let mut restarted = RaftNode::recover(0, 3, storage);
    assert_eq!(restarted.current_term(), 3);
    assert_eq!(restarted.voted_for(), Some(1));
    assert_eq!(restarted.role(), Role::Follower);

    // مرشّح آخر في نفس الدورة 3 يجب أن يُرفَض بعد إعادة التشغيل!
    let reply2 = restarted.handle_request_vote(RequestVoteArgs {
        term: 3,
        candidate_id: 2,
        last_log_index: 0,
        last_log_term: 0,
    });
    assert!(
        !reply2.vote_granted,
        "لا يجوز منح صوت ثانٍ لمرشح آخر في نفس الدورة بعد إعادة التشغيل"
    );

    // نفس المرشح الأصلي (1) في نفس الدورة يبقى مقبولًا (idempotent retry)
    let reply_same = restarted.handle_request_vote(RequestVoteArgs {
        term: 3,
        candidate_id: 1,
        last_log_index: 0,
        last_log_term: 0,
    });
    assert!(reply_same.vote_granted);
}

#[test]
fn raft_rejects_vote_for_stale_log_and_truncates_conflicting_entries() {
    let mut follower = RaftNode::recover(1, 3, InMemoryStorage::new());
    // اقبل قيدين في الدورة 2
    let r1 = follower.handle_append_entries(AppendEntriesArgs {
        term: 2,
        leader_id: 0,
        prev_log_index: 0,
        prev_log_term: 0,
        entries: vec![
            LogEntry {
                term: 2,
                command: 10,
            },
            LogEntry {
                term: 2,
                command: 20,
            },
        ],
        leader_commit: 1,
    });
    assert!(r1.success);
    assert_eq!(follower.commit_index(), 1);

    // مرشح بسجل أقدم (term 1) يجب أن يُرفَض رغم أن دورته الحالية أعلى (term 3)
    let vote_stale = follower.handle_request_vote(RequestVoteArgs {
        term: 3,
        candidate_id: 2,
        last_log_index: 5,
        last_log_term: 1,
    });
    assert!(!vote_stale.vote_granted);
    assert_eq!(follower.current_term(), 3);

    // قائد جديد في الدورة 4 يصحّح القيد الثاني المتعارض ويحافظ على القيد الأول
    let r2 = follower.handle_append_entries(AppendEntriesArgs {
        term: 4,
        leader_id: 2,
        prev_log_index: 1,
        prev_log_term: 2,
        entries: vec![
            LogEntry {
                term: 4,
                command: 99,
            },
            LogEntry {
                term: 4,
                command: 100,
            },
        ],
        leader_commit: 3,
    });
    assert!(r2.success);
    assert_eq!(follower.log().len(), 3);
    assert_eq!(follower.entry_at(1).unwrap().command, 10);
    assert_eq!(follower.entry_at(2).unwrap().command, 99);
    assert_eq!(follower.entry_at(3).unwrap().command, 100);
    assert_eq!(follower.commit_index(), 3);

    // رسالة قديمة/مكررة أقصر لا يجوز أن تقتطع القيود المتطابقة اللاحقة
    let r_dup = follower.handle_append_entries(AppendEntriesArgs {
        term: 4,
        leader_id: 2,
        prev_log_index: 0,
        prev_log_term: 0,
        entries: vec![LogEntry {
            term: 2,
            command: 10,
        }],
        leader_commit: 1,
    });
    assert!(r_dup.success);
    assert_eq!(
        follower.log().len(),
        3,
        "الرسالة المكررة الأقصر لا يجوز أن تحذف قيودًا متطابقة لاحقة"
    );
    assert_eq!(follower.commit_index(), 3);
}

fn replicate_once(
    leader: &mut RaftNode<InMemoryStorage>,
    follower: &mut RaftNode<InMemoryStorage>,
) -> AppendEntriesReply {
    let args = leader
        .build_append_entries(follower.id())
        .expect("القائد يجب أن يبني رسالة AppendEntries للتابع");
    let reply = follower.handle_append_entries(args);
    leader.handle_append_entries_reply(follower.id(), reply.clone());
    reply
}

#[test]
fn raft_leader_does_not_commit_previous_term_entry_before_current_term_quorum() {
    let mut node0 = RaftNode::recover(0, 3, InMemoryStorage::new());
    let mut node1 = RaftNode::recover(1, 3, InMemoryStorage::new());
    let mut node2 = RaftNode::recover(2, 3, InMemoryStorage::new());

    // 1) انتخاب العقدة 0 قائدًا في الدورة 1 واقتراح قيد غير منسوخ بعد
    let rpcs_t1 = node0.start_election();
    assert_eq!(rpcs_t1.len(), 2);
    let vote_t1 = node1.handle_request_vote(rpcs_t1[0].1.clone());
    assert!(vote_t1.vote_granted);
    assert!(node0.handle_request_vote_reply(1, vote_t1));
    assert_eq!(node0.role(), Role::Leader);
    assert_eq!(node0.current_term(), 1);

    assert_eq!(node0.propose(101), Some(1));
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

    let rpcs_t2 = node0.start_election();
    assert_eq!(rpcs_t2.len(), 2);
    let vote_t2 = node1.handle_request_vote(rpcs_t2[0].1.clone());
    assert!(vote_t2.vote_granted);
    assert!(node0.handle_request_vote_reply(1, vote_t2));
    assert_eq!(node0.role(), Role::Leader);
    assert_eq!(node0.current_term(), 2);
    assert_eq!(node0.commit_index(), 0);

    // 3) نسخ القيد من الدورة السابقة (term 1) إلى الأغلبية (node1 ثم node2):
    //    وفق قاعدة Figure 8 (§5.4.2) لا يجوز رفع commit_index قبل التزام قيد من الدورة الحالية (term 2)
    let mut synced_node1 = false;
    for _ in 0..4 {
        let reply = replicate_once(&mut node0, &mut node1);
        if reply.success && reply.match_index == 1 {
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
        let reply = replicate_once(&mut node0, &mut node2);
        if reply.success && reply.match_index == 1 {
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
    assert_eq!(node0.propose(202), Some(2));
    assert_eq!(node0.term_at(2), Some(2));
    assert_eq!(node0.commit_index(), 0);

    let reply_t2 = replicate_once(&mut node0, &mut node1);
    assert!(reply_t2.success);
    assert_eq!(reply_t2.match_index, 2);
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
        None,
        "لا يجوز قبول propose قبل أن تصبح العقدة Leader"
    );
    assert_eq!(node.build_append_entries(0), None);

    let rpcs = node.start_election();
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

    assert_eq!(node.propose(42), Some(1));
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

    assert_eq!(node.propose(84), Some(2));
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

pub(super) fn run_fault_injection_seed(seed: u64) -> usize {
    let mut sim = SimCluster::new(5, seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));

    // المرحلة 1: 80 خطوة مع حقن أعطال (تقسيم شبكة، تعطّل، إعادة إقلاع، إسقاط/تكرار/إعادة ترتيب)
    for step in 0..80 {
        let action = next_splitmix64(&mut sim.rng) % 100;
        if action < 18 {
            let candidate = (next_splitmix64(&mut sim.rng) as usize) % 5;
            sim.trigger_election(candidate, true);
        } else if action < 38 {
            sim.propose_on_any_leader();
            sim.broadcast_append_entries(true);
        } else if action < 55 {
            sim.broadcast_append_entries(true);
        } else if action < 65 {
            // تقسيم عشوائي إلى مجموعتين
            for p in &mut sim.partitions {
                *p = (next_splitmix64(&mut sim.rng) % 2) as u8;
            }
        } else if action < 73 {
            // تعطّل عقدة عشوائية (مع إبقاء أغلبية على الأقل قد تعود لاحقًا)
            let victim = (next_splitmix64(&mut sim.rng) as usize) % 5;
            sim.crash_node(victim);
        } else if action < 82 {
            // إعادة تشغيل عقدة متعطّلة من تخزينها الدائم
            let id = (next_splitmix64(&mut sim.rng) as usize) % 5;
            sim.restart_node(id);
        } else {
            sim.heal_all();
        }

        for _ in 0..6 {
            sim.deliver_one(true);
        }
        sim.check_invariants(seed, step);
    }

    // المرحلة 2: التئام الشبكة وعودة جميع العقد والتحقق من الحيوية (Liveness) والالتزام
    sim.heal_all();
    let leader_candidate = (seed as usize) % 5;
    sim.trigger_election(leader_candidate, false);
    for step in 80..120 {
        if !sim.nodes.iter().flatten().any(|n| n.role() == Role::Leader) && step % 5 == 0 {
            let cand = (step + seed as usize) % 5;
            sim.trigger_election(cand, false);
        }
        if step == 90 || step == 100 {
            sim.propose_on_any_leader();
        }
        sim.broadcast_append_entries(false);
        for _ in 0..15 {
            sim.deliver_one(false);
        }
        sim.check_invariants(seed, step);
    }

    assert!(
        !sim.committed_history.is_empty(),
        "seed {seed}: بعد التئام الشبكة يجب انتخاب قائد والتزام أمر واحد على الأقل"
    );

    // المرحلة 3: التحقق من ديمومة القيود المُلتزَم بها بعد تعطّل وإعادة إقلاع الأغلبية
    for id in 0..5 {
        sim.crash_node(id);
    }
    for id in 0..5 {
        sim.restart_node(id);
    }
    for (&idx, expected) in &sim.committed_history {
        let survivors = sim
            .nodes
            .iter()
            .flatten()
            .filter(|n| n.entry_at(idx) == Some(expected))
            .count();
        assert!(
            survivors >= 3,
            "seed {seed}: القيد المُلتزَم به عند الفهرس {idx} يجب أن ينجو على أغلبية العقد بعد إعادة التشغيل"
        );
    }

    sim.committed_history.len()
}
