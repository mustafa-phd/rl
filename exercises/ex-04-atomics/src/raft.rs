//! # درس 4.6 (متقدم): تنفيذ عملي لخوارزمية الإجماع `Raft` مع التخزين الدائم وحقن الأعطال الحتمي (`DST`)
//!
//! يبني المتعلّم في هذه الوحدة قلب عقدة **Raft** (بمعيار MIT 6.5840 وورقة Ongaro & Ousterhout):
//! 1. **الحالة الدائمة والاستعادة بعد التعطّل (`RaftStorage` و `RaftNode::recover`):**
//!    حفظ `current_term` و `voted_for` و `log` قبل إرسال أي رد RPC، ثم إسقاط الحالة المتطايرة
//!    واستعادتها من التخزين الدائم دون تصويت مزدوج في نفس الدورة أو فقدان قيود مُلتزَم بها.
//! 2. **انتخاب القائد (`start_election` / `handle_request_vote` / `handle_request_vote_reply`):**
//!    ترقية الدورة، التنحّي عند رؤية دورة أعلى، فحص حداثة السجل (§5.4.1)، وبلوغ نصاب الأغلبية.
//! 3. **نسخ السجلات والالتزام (`propose` / `build_append_entries` / `handle_append_entries` / `handle_append_entries_reply`):**
//!    التحقق من تطابق `(prev_log_index, prev_log_term)`، اقتطاع القيود المتعارضة دون مسح
//!    القيود المتطابقة عند وصول رسائل مكررة أو متأخرة، وتطبيق قاعدة الالتزام في الدورة الحالية فقط (Figure 8).
//! 4. **محاكي حقن الأعطال الحتمي عبر 30 بذرة (`tests`):**
//!    يحقن تقسيمات الشبكة (`Partitions`)، إسقاط الرسائل، تكرارها، إعادة ترتيبها، وتعطّل العقد
//!    وإعادة تشغيلها، ويتحقق في كل خطوة من ثوابت:
//!    - **Election Safety** (قائد واحد على الأكثر في كل دورة).
//!    - **Log Matching** (تطابق البادئة عند تساوي الفهرس والدورة).
//!    - **State Machine Safety & Crash Durability** (ثبات القيود المُلتزَم بها عبر جميع العقد وعبر إعادة التشغيل).
//!
//! شغّل اختبارات هذه الوحدة:
//! ```text
//! cargo test --manifest-path exercises/Cargo.toml -p ex-04-atomics raft::
//! ```

use std::collections::{BTreeMap, BTreeSet};

/// معرّف عقدة في عنقود Raft (`0..cluster_size`).
pub type NodeId = usize;

/// قيد واحد في سجل Raft (الفهرسة المنطقية تبدأ من 1، والفهرس 0 حارس افتراضي بدورة 0).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogEntry {
    pub term: u64,
    pub command: u64,
}

/// الحالة الدائمة التي يجب حفظها في التخزين المستقر قبل الرد على أي طلب RPC.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PersistentState {
    pub current_term: u64,
    pub voted_for: Option<NodeId>,
    pub log: Vec<LogEntry>,
}

/// مرجع مستعار للحالة الدائمة يُمرَّر إلى [`RaftStorage::save_state`] دون تخصيص مؤقت لسجل `Vec<LogEntry>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PersistentStateRef<'a> {
    pub current_term: u64,
    pub voted_for: Option<NodeId>,
    pub log: &'a [LogEntry],
}

impl PersistentStateRef<'_> {
    /// ينشئ نسخة مملوكة ([`PersistentState`]) بنسخة واحدة فقط لشريحة السجل.
    pub fn to_owned_state(&self) -> PersistentState {
        PersistentState {
            current_term: self.current_term,
            voted_for: self.voted_for,
            log: self.log.to_vec(),
        }
    }
}

/// واجهة التخزين الدائم لعقدة Raft (تُستخدم لمحاكاة التعطّل وإعادة التشغيل).
pub trait RaftStorage {
    /// حمّل آخر حالة دائمة محفوظة (أو `None` عند أول إقلاع لعقدة جديدة).
    fn load_state(&self) -> Option<PersistentState>;
    /// احفظ الحالة الدائمة الحالية على نحو ذرّي قبل إرسال أي رد RPC دون نسخ مؤقت من المتصل.
    fn save_state(&mut self, state: PersistentStateRef<'_>);
}

/// مخزن دائم في الذاكرة لمحاكاة القرص المستقر عبر دورات التعطّل وإعادة التشغيل.
#[derive(Debug, Clone, Default)]
pub struct InMemoryStorage {
    state: Option<PersistentState>,
    save_count: usize,
}

impl InMemoryStorage {
    /// أنشئ مخزنًا فارغًا لعقدة جديدة.
    pub fn new() -> Self {
        Self::default()
    }

    /// عدد مرات استدعاء `save_state` (للتحقق من التثبيت الصريح عند تغيّر الحالة الدائمة).
    pub fn save_count(&self) -> usize {
        self.save_count
    }
}

impl RaftStorage for InMemoryStorage {
    fn load_state(&self) -> Option<PersistentState> {
        self.state.clone()
    }

    fn save_state(&mut self, state: PersistentStateRef<'_>) {
        match &mut self.state {
            Some(existing) => {
                existing.current_term = state.current_term;
                existing.voted_for = state.voted_for;
                existing.log.clear();
                existing.log.extend_from_slice(state.log);
            }
            None => {
                self.state = Some(state.to_owned_state());
            }
        }
        self.save_count += 1;
    }
}

/// دور عقدة Raft في آلة الحالات.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Follower,
    Candidate,
    Leader,
}

/// طلب تصويت `RequestVote` يرسله المرشّح لبقية العقد.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestVoteArgs {
    pub term: u64,
    pub candidate_id: NodeId,
    pub last_log_index: u64,
    pub last_log_term: u64,
}

/// رد `RequestVote` من العقدة المستقبِلة.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestVoteReply {
    pub term: u64,
    pub vote_granted: bool,
}

/// طلب نسخ السجل أو نبضة القلب `AppendEntries` من القائد إلى تابع.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppendEntriesArgs {
    pub term: u64,
    pub leader_id: NodeId,
    pub prev_log_index: u64,
    pub prev_log_term: u64,
    pub entries: Vec<LogEntry>,
    pub leader_commit: u64,
}

/// رد `AppendEntries` من التابع إلى القائد.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppendEntriesReply {
    pub term: u64,
    pub success: bool,
    pub match_index: u64,
}

/// عقدة Raft كاملة الحالة (دائمة + متطايرة) تعمل بحتمية كاملة باستخدام `BTreeMap` و `BTreeSet`.
#[derive(Debug)]
pub struct RaftNode<S: RaftStorage> {
    id: NodeId,
    cluster_size: usize,
    storage: S,
    // الحالة الدائمة
    current_term: u64,
    voted_for: Option<NodeId>,
    log: Vec<LogEntry>,
    // الحالة المتطايرة لجميع العقد
    role: Role,
    commit_index: u64,
    // الحالة المتطايرة للمرشّح والقائد
    votes_received: BTreeSet<NodeId>,
    next_index: BTreeMap<NodeId, u64>,
    match_index: BTreeMap<NodeId, u64>,
}

impl<S: RaftStorage> RaftNode<S> {
    /// أقلع العقدة أو استعِدها بعد تعطّل من مخزنها الدائم `storage`.
    ///
    /// - حمّل `PersistentState` من `storage.load_state()` (أو القيم الافتراضية `term = 0`,
    ///   `voted_for = None`, `log = []` عند الإقلاع الأول).
    /// - هيّئ الحالة المتطايرة: `role = Role::Follower`، `commit_index = 0`، ومجموعات فارغة.
    pub fn recover(_id: NodeId, _cluster_size: usize, _storage: S) -> Self {
        todo!("حمّل الحالة الدائمة من storage وهيّئ الحالة المتطايرة لعقدة Raft")
    }

    /// أسقط الحالة المتطايرة للعقدة وأعد مخزنها الدائم لمحاكاة تعطّل العقدة وإعادة إقلاعها لاحقًا.
    pub fn into_storage(self) -> S {
        self.storage
    }

    pub fn id(&self) -> NodeId {
        self.id
    }

    pub fn cluster_size(&self) -> usize {
        self.cluster_size
    }

    pub fn storage(&self) -> &S {
        &self.storage
    }

    pub fn role(&self) -> Role {
        self.role
    }

    pub fn current_term(&self) -> u64 {
        self.current_term
    }

    pub fn voted_for(&self) -> Option<NodeId> {
        self.voted_for
    }

    pub fn commit_index(&self) -> u64 {
        self.commit_index
    }

    pub fn log(&self) -> &[LogEntry] {
        &self.log
    }

    /// فهرس آخر قيد في السجل (1-indexed؛ يُعيد `0` إذا كان السجل فارغًا).
    pub fn last_log_index(&self) -> u64 {
        self.log.len() as u64
    }

    /// دورة آخر قيد في السجل (أو `0` إذا كان السجل فارغًا).
    pub fn last_log_term(&self) -> u64 {
        self.log.last().map_or(0, |e| e.term)
    }

    /// دورة القيد عند الفهرس المنطقي `index` (`0` يُعيد `Some(0)`).
    pub fn term_at(&self, index: u64) -> Option<u64> {
        if index == 0 {
            Some(0)
        } else {
            self.log.get((index - 1) as usize).map(|e| e.term)
        }
    }

    /// القيد عند الفهرس المنطقي `index` (`1..=last_log_index`).
    pub fn entry_at(&self, index: u64) -> Option<&LogEntry> {
        if index == 0 {
            None
        } else {
            self.log.get((index - 1) as usize)
        }
    }

    /// نصاب الأغلبية اللازم للانتخاب والالتزام (`cluster_size / 2 + 1`).
    pub fn majority(&self) -> usize {
        self.cluster_size / 2 + 1
    }

    #[allow(dead_code)]
    fn persist(&mut self) {
        self.storage.save_state(PersistentStateRef {
            current_term: self.current_term,
            voted_for: self.voted_for,
            log: &self.log,
        });
    }

    #[allow(dead_code)]
    fn step_down(&mut self, new_term: u64) {
        self.current_term = new_term;
        self.voted_for = None;
        self.role = Role::Follower;
        self.votes_received.clear();
        self.persist();
    }

    /// ابدأ دورة انتخاب جديدة:
    ///
    /// - ارفع `current_term` بمقدار 1، حوّل الدور إلى `Role::Candidate`، صوّت لنفسك
    ///   (`voted_for = Some(self.id)`)، واحفظ الحالة الدائمة في `storage`.
    /// - هيّئ `votes_received` لتحتوي على `self.id` فقط (وإذا كان العنقود من عقدة واحدة
    ///   يمكن ترقيتها مباشرة إلى قائد).
    /// - أعد قائمة `(peer_id, RequestVoteArgs)` لجميع الأقران الآخرين بترتيب تصاعدي.
    pub fn start_election(&mut self) -> Vec<(NodeId, RequestVoteArgs)> {
        let _ = (&self.votes_received, &self.next_index, &self.match_index);
        todo!("ارفع الدورة وصوّت لنفسك واحفظ الحالة الدائمة وأرسل طلبات RequestVote للأقران")
    }

    /// عالج طلب `RequestVote`:
    ///
    /// - إذا كان `args.term < self.current_term`: ارفض التصويت وأعد دورتك الحالية.
    /// - إذا كان `args.term > self.current_term`: تنحَّ إلى `Follower`، حدّث `current_term`،
    ///   صفّر `voted_for`، واحفظ الحالة الدائمة.
    /// - امنح الصوت فقط إذا كان `(voted_for.is_none() || voted_for == Some(args.candidate_id))`
    ///   وكان سجل المرشّح أحدث أو مساويًا لسجل العقدة (§5.4.1):
    ///   `args.last_log_term > my_last_term || (args.last_log_term == my_last_term && args.last_log_index >= my_last_index)`.
    /// - عند منح الصوت: سجّل `voted_for = Some(args.candidate_id)` واحفظ الحالة الدائمة قبل الرد.
    pub fn handle_request_vote(&mut self, _args: RequestVoteArgs) -> RequestVoteReply {
        todo!("نفّذ قواعد RequestVote مع التحديث الدائم قبل منح الصوت وفحص حداثة السجل")
    }

    /// عالج رد `RequestVoteReply` من العقدة `from`:
    ///
    /// - إذا كان `reply.term > self.current_term`: تنحَّ إلى `Follower` واحفظ الحالة وأعد `false`.
    /// - إذا لم تعد العقدة `Candidate` أو كان `reply.term != self.current_term`: أعد `false`.
    /// - إذا كان `reply.vote_granted`: أضف `from` إلى `votes_received`.
    /// - إذا بلغ عدد الأصوات `self.majority()`: تحوّل إلى `Role::Leader`، هيّئ `next_index`
    ///   بقيمة `last_log_index + 1` و `match_index` بـ `0` (ولنفسك بـ `last_log_index`)، وأعد `true`.
    pub fn handle_request_vote_reply(&mut self, _from: NodeId, _reply: RequestVoteReply) -> bool {
        todo!("اجمع الأصوات وتنحَّ عند دورة أعلى وتولَّ القيادة عند بلوغ الأغلبية")
    }

    /// اقترح أمرًا جديدًا على هذه العقدة:
    ///
    /// - إذا لم تكن العقدة `Role::Leader`، أعد `None`.
    /// - وإلا ألحق `LogEntry { term: self.current_term, command }` بالسجل، احفظ الحالة الدائمة،
    ///   حدّث `match_index[self.id]` و `next_index[self.id]`، وأعد `Some(new_index)`.
    pub fn propose(&mut self, _command: u64) -> Option<u64> {
        todo!("ألحق الأمر بسجل القائد واحفظ الحالة الدائمة وأعد الفهرس الجديد")
    }

    /// ابنِ رسالة `AppendEntriesArgs` للتابع `peer` بناءً على `next_index[peer]`.
    ///
    /// - أعد `None` إذا لم تكن العقدة قائدًا أو كان `peer == self.id` أو خارج النطاق.
    pub fn build_append_entries(&self, _peer: NodeId) -> Option<AppendEntriesArgs> {
        todo!("ابنِ رسالة AppendEntries للتابع انطلاقًا من next_index[peer]")
    }

    /// عالج طلب `AppendEntries`:
    ///
    /// - إذا كان `args.term < self.current_term`: ارفض الطلب (`success = false`).
    /// - إذا كان `args.term > self.current_term`: تنحَّ وحدّث الدورة وصفّر `voted_for` واحفظ الحالة.
    /// - إذا كان `args.term == self.current_term` وكانت العقدة `Candidate`: تنحَّ إلى `Follower`.
    /// - تحقق من تطابق السجل عند `args.prev_log_index` مع `args.prev_log_term`؛ إن لم يطابق
    ///   أعد `success = false`.
    /// - عند التطابق: مرّ على `args.entries` — إن وجد قيد قائم بنفس الفهرس ودورة مختلفة فاقتطع
    ///   منه وما بعده، وألحق القيود الجديدة غير الموجودة فقط (لحماية السجل من الرسائل المتأخرة أو المكررة)،
    ///   واحفظ الحالة الدائمة عند تعديل السجل.
    /// - حدّث `commit_index`: إذا كان `args.leader_commit > self.commit_index` فارفعه إلى
    ///   `args.leader_commit.min(args.prev_log_index + args.entries.len() as u64)` (بشرط عدم خفضه).
    pub fn handle_append_entries(&mut self, _args: AppendEntriesArgs) -> AppendEntriesReply {
        todo!("نفّذ فحص اتساق السجل واقتطاع التعارضات وحفظ السجل وتحديث commit_index")
    }

    /// عالج رد `AppendEntriesReply` لدى القائد:
    ///
    /// - إذا كان `reply.term > self.current_term`: تنحَّ إلى `Follower` واحفظ الحالة.
    /// - إذا لم تعد العقدة قائدًا أو كان `reply.term != self.current_term`: تجاهل الرد.
    /// - إذا نجح النسخ (`reply.success`): حدّث `match_index[from]` بشكل غير متناقص
    ///   وحدّث `next_index[from] = match_index[from] + 1`، ثم ارفع `commit_index` إلى أعلى فهرس
    ///   `n` يحقق `term_at(n) == Some(self.current_term)` وتطابق عليه أغلبية العقد (Figure 8).
    /// - إذا فشل النسخ: أنقص `next_index[from]` بمقدار 1 (دون النزول عن `1`).
    pub fn handle_append_entries_reply(&mut self, _from: NodeId, _reply: AppendEntriesReply) {
        todo!("حدّث match_index و next_index وارفع commit_index وفق قاعدة Figure 8")
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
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
                        self.committed_history.insert(idx, entry.clone());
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

    #[test]
    fn raft_multi_seed_deterministic_fault_injection_preserves_safety_and_liveness() {
        const SEEDS: u64 = 30;
        let mut total_committed_across_seeds = 0usize;

        for seed in 1..=SEEDS {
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
            total_committed_across_seeds += sim.committed_history.len();

            // المرحلة 3: التحقق من ديمومة القيود المُلتزَم بها بعد تعطّل وإعادة إقلاع الأغلبية
            let committed_snapshot = sim.committed_history.clone();
            for id in 0..5 {
                sim.crash_node(id);
            }
            for id in 0..5 {
                sim.restart_node(id);
            }
            for (&idx, expected) in &committed_snapshot {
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
        }

        assert!(
            total_committed_across_seeds >= SEEDS as usize,
            "يجب التزام قيود عبر جميع البذور الـ {SEEDS}"
        );
    }
}
