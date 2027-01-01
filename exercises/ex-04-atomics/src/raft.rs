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

use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// معرّف عقدة في عنقود Raft (`0..cluster_size`).
pub type NodeId = usize;

/// ساعة محاكاة حتمية تُحقَن في `RaftNode::start_election` لتسجيل أحداث التتبّع بلا `SystemTime`.
pub trait TickClock {
    fn now(&self) -> u64;
}

/// مولّد أرقام عشوائية حتمي يُحقَن في `RaftNode::start_election` لتحديد مهلة الانتخاب.
pub trait Rng {
    fn gen_range(&mut self, low: u64, high: u64) -> u64;
}

/// رسالة RPC مُرسَلة عبر واجهة الشبكة الحتمية [`Network`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rpc {
    RequestVote(RequestVoteArgs),
    RequestVoteReply(RequestVoteReply),
    AppendEntries(AppendEntriesArgs),
    AppendEntriesReply(AppendEntriesReply),
}

/// واجهة شبكة حتمية تُحقَن في `RaftNode::start_election` لإرسال رسائل `Rpc` إلى الأقران.
pub trait Network {
    fn send(&mut self, from: NodeId, to: NodeId, rpc: Rpc);
}

/// حدث تتبّع حتمي يُسجَّل أثناء تشغيل آلة حالات Raft.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TraceEvent {
    ElectionStarted { tick: u64, node: NodeId, term: u64 },
}

/// قيد واحد في سجل Raft (الفهرسة المنطقية تبدأ من 1، والفهرس 0 حارس افتراضي بدورة 0).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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

impl PersistentState {
    /// يعيد عرضًا مستعارًا ([`PersistentStateRef`]) للحالة الدائمة دون استنساخ السجل.
    pub fn as_ref(&self) -> PersistentStateRef<'_> {
        PersistentStateRef {
            current_term: self.current_term,
            voted_for: self.voted_for,
            log: &self.log,
        }
    }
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
    /// أعِر آخر حالة دائمة محفوظة كعرضٍ صفري النسخ ([`PersistentStateRef`]) متى احتفظ المخزن بنسخة في الذاكرة.
    fn state_ref(&self) -> Option<PersistentStateRef<'_>> {
        None
    }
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
        self.state_ref().map(|state| state.to_owned_state())
    }

    fn state_ref(&self) -> Option<PersistentStateRef<'_>> {
        self.state.as_ref().map(PersistentState::as_ref)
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
    pub last_log_index: usize,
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
    pub prev_log_index: usize,
    pub prev_log_term: u64,
    pub entries: Vec<LogEntry>,
    pub leader_commit: usize,
}

/// رد `AppendEntries` من التابع إلى القائد.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppendEntriesReply {
    pub term: u64,
    pub success: bool,
    pub match_index: usize,
}

/// السقف الافتراضي لعدد القيود المحفوظة في سجل [`RaftNode`] لمنع استنزاف الذاكرة (`OOM DoS`).
pub const DEFAULT_MAX_LOG_ENTRIES: usize = 10_000;

/// أخطاء اقتراح أوامر جديدة على [`RaftNode`].
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RaftError {
    /// العقدة ليست في حالة [`Role::Leader`] حاليًا فلا يمكنها قبول اقتراحات العملاء.
    NotLeader,
    /// بلغ سجل العقدة السقف الأقصى (`max_log_entries`) ففشل الاقتراح مغلقًا.
    LogCapacityExceeded { max: usize },
}

/// عقدة Raft كاملة الحالة (دائمة + متطايرة) تعمل بحتمية كاملة وبسقف سجل صارم (`max_log_entries`).
#[derive(Debug)]
pub struct RaftNode<S: RaftStorage> {
    id: NodeId,
    cluster_size: usize,
    storage: S,
    max_log_entries: usize,
    // الحالة الدائمة
    current_term: u64,
    voted_for: Option<NodeId>,
    log: VecDeque<LogEntry>,
    // الحالة المتطايرة لجميع العقد
    role: Role,
    commit_index: usize,
    // الحالة المتطايرة للمرشّح والقائد
    votes_received: BTreeSet<NodeId>,
    next_index: BTreeMap<NodeId, usize>,
    match_index: BTreeMap<NodeId, usize>,
}

impl<S: RaftStorage> RaftNode<S> {
    /// أقلع العقدة أو استعِدها بعد تعطّل من مخزنها الدائم `storage` بالسقف الافتراضي [`DEFAULT_MAX_LOG_ENTRIES`].
    pub fn recover(id: NodeId, cluster_size: usize, storage: S) -> Self {
        Self::recover_with_max_log(id, cluster_size, storage, DEFAULT_MAX_LOG_ENTRIES)
    }

    /// أقلع العقدة أو استعِدها من `storage` بسقف صريح (`max_log_entries`) لعدد قيود السجل.
    ///
    /// - حمّل `PersistentState` من `storage.load_state()` (أو القيم الافتراضية `term = 0`,
    ///   `voted_for = None`, `log = []` عند الإقلاع الأول).
    /// - هيّئ الحالة المتطايرة: `role = Role::Follower`، `commit_index = 0`، ومجموعات فارغة.
    pub fn recover_with_max_log(
        _id: NodeId,
        _cluster_size: usize,
        _storage: S,
        _max_log_entries: usize,
    ) -> Self {
        todo!("حمّل الحالة الدائمة من storage وهيّئ الحالة المتطايرة مع حفظ max_log_entries")
    }

    /// السقف الأقصى لعدد القيود المسموح بحفظها في سجل العقدة.
    pub const fn max_log_entries(&self) -> usize {
        self.max_log_entries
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

    pub fn commit_index(&self) -> usize {
        self.commit_index
    }

    pub fn log(&self) -> &VecDeque<LogEntry> {
        &self.log
    }

    /// فهرس آخر قيد في السجل (1-indexed؛ يُعيد `0` إذا كان السجل فارغًا).
    pub fn last_log_index(&self) -> usize {
        self.log.len()
    }

    /// دورة آخر قيد في السجل (أو `0` إذا كان السجل فارغًا).
    pub fn last_log_term(&self) -> u64 {
        self.log.back().map_or(0, |e| e.term)
    }

    /// دورة القيد عند الفهرس المنطقي `index` (`0` يُعيد `Some(0)`).
    pub fn term_at(&self, index: usize) -> Option<u64> {
        if index == 0 {
            Some(0)
        } else {
            self.log.get(index - 1).map(|e| e.term)
        }
    }

    /// القيد عند الفهرس المنطقي `index` (`1..=last_log_index`).
    pub fn entry_at(&self, index: usize) -> Option<&LogEntry> {
        if index == 0 {
            None
        } else {
            self.log.get(index - 1)
        }
    }

    /// نصاب الأغلبية اللازم للانتخاب والالتزام (`cluster_size / 2 + 1`).
    pub fn majority(&self) -> usize {
        self.cluster_size / 2 + 1
    }

    #[allow(dead_code)]
    fn persist(&mut self) {
        let slice = self.log.make_contiguous();
        self.storage.save_state(PersistentStateRef {
            current_term: self.current_term,
            voted_for: self.voted_for,
            log: slice,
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

    /// ابدأ دورة انتخاب جديدة عبر واجهات المحاكاة الحتمية (`TickClock`، `Rng`، `Network`، `TraceEvent`):
    ///
    /// - ارفع `current_term` بمقدار 1، حوّل الدور إلى `Role::Candidate`، صوّت لنفسك
    ///   (`voted_for = Some(self.id)`)، واحفظ الحالة الدائمة في `storage`.
    /// - هيّئ `votes_received` لتحتوي على `self.id` فقط، وسجّل [`TraceEvent::ElectionStarted`]
    ///   في `trace` بالوقت `clock.now()`.
    /// - إذا بلغ عدد الأصوات النصاب فورًا (`cluster_size == 1`، أي `votes_received.len() >= self.majority()`):
    ///   يجب ترقية العقدة مباشرةً إلى `Role::Leader` وتهيئة `next_index` بقيمة `last_log_index + 1`
    ///   و `match_index` بـ `0` (ولنفسك بـ `last_log_index`)، ثم العودة دون إرسال رسائل.
    /// - وإلا أرسل `Rpc::RequestVote(RequestVoteArgs { ... })` عبر `net.send(self.id, peer, ...)`
    ///   لجميع الأقران الآخرين بترتيب تصاعدي.
    pub fn start_election(
        &mut self,
        _clock: &impl TickClock,
        _rng: &mut impl Rng,
        _net: &mut impl Network,
        _trace: &mut Vec<TraceEvent>,
    ) {
        let _ = (&self.votes_received, &self.next_index, &self.match_index);
        todo!(
            "ارفع الدورة وصوّت لنفسك واحفظ الحالة الدائمة وأرسل طلبات RequestVote للأقران عبر Network"
        )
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
    /// - إذا لم تكن العقدة `Role::Leader`، أعد `Err(RaftError::NotLeader)`.
    /// - إذا بلغ `self.log.len() >= self.max_log_entries`، أعد `Err(RaftError::LogCapacityExceeded { max: self.max_log_entries })`
    ///   بفشل مغلق دون تعديل السجل.
    /// - وإلا ألحق `LogEntry { term: self.current_term, command }` بالسجل، احفظ الحالة الدائمة،
    ///   وحدّث `match_index[self.id]` و `next_index[self.id]`.
    /// - إذا كان القائد وحده يحقّق نصاب الأغلبية (`self.majority() == 1`): يجب رفع `commit_index`
    ///   فورًا إلى `new_index` (دون انتظار ردود `AppendEntriesReply` من أقران غير موجودين).
    /// - أعد `Ok(new_index)`.
    pub fn propose(&mut self, _command: u64) -> Result<usize, RaftError> {
        let _ = self.max_log_entries;
        todo!("تحقق من القيادة وسقف max_log_entries ثم ألحق الأمر واحفظ الحالة الدائمة")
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
    /// - عند التطابق: إذا كان طول السجل الناتج بعد إلحاق القيود الجديدة سيتجاوز `self.max_log_entries`،
    ///   ارفض الطلب بفشل مغلق (`success = false`) دون تعديل السجل.
    /// - وإلا مرّ على `args.entries` — إن وجد قيد قائم بنفس الفهرس ودورة مختلفة فاقتطع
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
#[path = "raft_tests.rs"]
mod tests;

#[cfg(all(test, not(loom)))]
#[test]
fn raft_multi_seed_deterministic_fault_injection_preserves_safety_and_liveness() {
    const SEEDS: u64 = 30;
    let mut total_committed_across_seeds = 0usize;
    for seed in 1..=SEEDS {
        total_committed_across_seeds += tests::run_fault_injection_seed(seed);
    }
    assert!(
        total_committed_across_seeds >= SEEDS as usize,
        "يجب التزام قيود عبر جميع البذور الـ {SEEDS}"
    );
}
