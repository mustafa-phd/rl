//! # درس 4.6: نصاب الإجماع (`Raft`/`BFT`) واختبار المحاكاة الحتمية (`DST`)
//!
//! - `raft_quorum`: حساب النصاب وأقصى عدد أعطال تعطل (`2f + 1`).
//! - `bft_quorum`: حساب النصاب وأقصى عدد أعطال بيزنطية (`3f + 1`).
//! - `ElectionSafetyTracker`: التحقق من ثابت **Election Safety** (قائد واحد على الأكثر في كل دورة).
//! - `seeded_dst_election_trace`: محاكاة انتخاب حتمية ببذرة ثابتة باستخدام `BTreeMap` و `SplitMix64`
//!   دون `HashMap` أو مصادر عشوائية خارجية.
//!
//! شغّل اختبارات هذه الوحدة:
//! ```text
//! cargo test --manifest-path exercises/Cargo.toml -p ex-04-atomics consensus::
//! ```

use crate::raft::{NodeId, RequestVoteArgs, RequestVoteReply, Role};
use std::collections::{BTreeMap, BTreeSet};

/// احسب `(quorum, max_crash_faults)` لعنقود Raft من `_nodes` عقدة.
///
/// - إذا كان `_nodes == 0`، أعد `None`.
/// - وإلا أعد أصغر نصاب أغلبية يضمن تقاطع أي نصابين في عقدة واحدة على الأقل (`2 * q > n`)
///   مع أقصى عدد أعطال تعطل (`CFT`) يتحمّله العنقود.
pub fn raft_quorum(_nodes: usize) -> Option<(usize, usize)> {
    todo!("احسب نصاب الأغلبية وأقصى عدد أعطال تعطل لـ Raft")
}

/// احسب `(quorum, max_byzantine_faults)` لنظام BFT بعُرف PBFT/HotStuff من `_nodes` عقدة.
///
/// - إذا كان `_nodes < 4`، أعد `None` (لا يمكن تحمّل أي عقدة بيزنطية بأقل من 4 عقد).
/// - وإلا اعتمد صيغة PBFT/HotStuff القياسية: `f = (n - 1) / 3` و `q = n - f`.
/// - يضمن `q = n - f` تقاطع أي نصابين في عقدة صادقة واحدة على الأقل
///   (`2 * q - n = n - 2 * f >= f + 1`) مع حفظ الحيوية (`Liveness`) عند صمت `f` عقدة.
/// - عندما يكون `n = 3 * f + 3` (مثل `n = 6` أو `n = 9`) يكون `q = n - f` أكبر بواحد من
///   الحد الأدنى الرياضي للتقاطع `ceil((n + f + 1) / 2)`؛ وهذا هو العُرف المعتمد هنا وفي
///   PBFT/HotStuff (`n = 6 -> Some((5, 1))`, `n = 9 -> Some((7, 2))`).
pub fn bft_quorum(_nodes: usize) -> Option<(usize, usize)> {
    todo!("احسب نصاب BFT بعُرف PBFT/HotStuff: f = (n - 1) / 3 و q = n - f")
}

/// مولّد أرقام شبه عشوائية حتمي (`SplitMix64`) مخصّص للمحاكاة الحتمية (`DST`).
pub fn next_splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// السقف الافتراضي لعدد الدورات المتتبَّعة داخل [`ElectionSafetyTracker`] لمنع استنزاف الذاكرة (`OOM DoS`).
pub const DEFAULT_MAX_TRACKED_TERMS: usize = 10_000;

/// أخطاء متعقّب ثابت أمان الانتخاب ([`ElectionSafetyTracker`]).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ElectionSafetyError {
    /// انتهاك ثابت **Election Safety**: تسجيل قائد مختلف في دورة لها قائد مسجّل مسبقًا.
    SplitBrain { existing: usize, conflicting: usize },
    /// تجاوز السقف الأقصى لعدد الدورات المحفوظة في المتعقّب (فشل مغلق).
    CapacityExceeded { max: usize },
}

/// متعقّب ثابت أمان الانتخاب (**Election Safety**): قائد واحد على الأكثر في كل دورة (`term`)
/// وبسقف سعة صارم لعدد الدورات المتتبَّعة.
///
/// يستخدم `BTreeMap` (وليس `HashMap`) للحفاظ على الحتمية الكاملة داخل المحاكي.
#[derive(Debug)]
pub struct ElectionSafetyTracker {
    leaders_by_term: BTreeMap<u64, usize>,
    max_terms: usize,
}

impl Default for ElectionSafetyTracker {
    fn default() -> Self {
        Self::with_capacity(DEFAULT_MAX_TRACKED_TERMS)
    }
}

impl ElectionSafetyTracker {
    /// أنشئ متعقّبًا فارغًا بالسقف الافتراضي ([`DEFAULT_MAX_TRACKED_TERMS`]).
    pub fn new() -> Self {
        Self::default()
    }

    /// أنشئ متعقّبًا فارغًا بسقف صريح (`max_terms`) لعدد الدورات المتتبَّعة.
    pub fn with_capacity(max_terms: usize) -> Self {
        Self {
            leaders_by_term: BTreeMap::new(),
            max_terms,
        }
    }

    /// السقف الأقصى لعدد الدورات المحفوظة في المتعقّب.
    pub const fn max_terms(&self) -> usize {
        self.max_terms
    }

    /// أعد معرّف القائد المسجّل للدورة `term` إن وُجد.
    pub fn leader_for(&self, term: u64) -> Option<usize> {
        self.leaders_by_term.get(&term).copied()
    }

    /// سجّل انتخاب `_node_id` قائدًا في الدورة `_term` مع فرض ثابت **Election Safety** وسقف السعة:
    ///
    /// - إذا كان نفس `_node_id` مسجّلًا بالفعل لهذه الدورة: أعد `Ok(())`.
    /// - إذا وُجد قائد مختلف `existing` في نفس الدورة:
    ///   أعد `Err(ElectionSafetyError::SplitBrain { existing, conflicting: _node_id })`.
    /// - إذا كانت الدورة جديدة وبلغ `self.leaders_by_term.len() >= self.max_terms`:
    ///   أعد `Err(ElectionSafetyError::CapacityExceeded { max: self.max_terms })` بفشل مغلق.
    /// - وإلا خزّن `(_term, _node_id)` وأعد `Ok(())`.
    pub fn record_leader(
        &mut self,
        _term: u64,
        _node_id: usize,
    ) -> Result<(), ElectionSafetyError> {
        let _ = (&self.leaders_by_term, self.max_terms);
        todo!("افرض ثابت Election Safety وسقف max_terms بفشل مغلق دون استبدال القائد المسجّل")
    }
}

/// ناخب/مرشّح Raft يطبّق قواعد انتخاب القائد الحقيقية (Figure 2 و §5.4.1) بدل التصويت العشوائي:
/// 1. **مقارنة الدورة (`term`):** رفض الطلبات ذات الدورة الأقدم (`args.term < current_term`)،
///    والتنحّي إلى `Role::Follower` مع تحديث `current_term` وتصفير `voted_for` عند رؤية دورة أعلى.
/// 2. **فحص حداثة السجل (§5.4.1):** قبول التصويت فقط إذا كان سجل المرشّح أحدث أو مساويًا
///    (`args.last_log_term > self.last_log_term || (args.last_log_term == self.last_log_term && args.last_log_index >= self.last_log_index)`).
/// 3. **صوت واحد لكل دورة:** لا يجوز التصويت لمرشّحَين مختلفَين في نفس الدورة
///    (`voted_for.is_none() || voted_for == Some(args.candidate_id)`).
/// 4. **نصاب الأغلبية الصارم (`> N / 2`):** لا يتحوّل المرشّح إلى `Role::Leader` إلا عند بلوغ
///    `votes_received.len() > cluster_size / 2`، أما التصويت المنقسم فيُبقيه `Candidate` (أو يتنحّى إلى `Follower`).
#[derive(Debug, Clone)]
pub struct ElectionVoter {
    id: NodeId,
    cluster_size: usize,
    current_term: u64,
    voted_for: Option<NodeId>,
    last_log_term: u64,
    last_log_index: u64,
    role: Role,
    votes_received: BTreeSet<NodeId>,
}

impl ElectionVoter {
    /// أنشئ عقدة ناخبة جديدة في الحالة `Role::Follower` بسجل آخره `(last_log_term, last_log_index)`.
    pub fn new(id: NodeId, cluster_size: usize, last_log_term: u64, last_log_index: u64) -> Self {
        Self {
            id,
            cluster_size,
            current_term: 0,
            voted_for: None,
            last_log_term,
            last_log_index,
            role: Role::Follower,
            votes_received: BTreeSet::new(),
        }
    }

    pub fn id(&self) -> NodeId {
        self.id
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

    pub fn votes_received(&self) -> usize {
        self.votes_received.len()
    }

    /// ابدأ جولة انتخاب جديدة وفق Raft Fig. 2:
    /// - ارفع `current_term` بمقدار 1، انتقل إلى `Role::Candidate`، صوّت لنفسك (`voted_for = Some(self.id)`),
    ///   وهيّئ `votes_received` لتحتوي على `self.id` فقط (وإن كان `cluster_size == 1` انتقل إلى `Role::Leader`).
    /// - أعد `RequestVoteArgs` الحامل لـ `(current_term, id, last_log_index, last_log_term)`.
    pub fn start_election(&mut self) -> RequestVoteArgs {
        let _ = (
            self.id,
            self.cluster_size,
            self.current_term,
            self.voted_for,
            self.last_log_term,
            self.last_log_index,
            self.role,
            &self.votes_received,
        );
        todo!("ارفع الدورة وانتقل إلى Candidate وصوّت لنفسك وأعد RequestVoteArgs")
    }

    /// عالج طلب `RequestVoteArgs` وفق قواعد Raft Fig. 2:
    /// - إذا كان `args.term < self.current_term`: ارفض التصويت وأعد `current_term`.
    /// - إذا كان `args.term > self.current_term`: حدّث `current_term`، صفّر `voted_for` و`votes_received`،
    ///   وتنحَّ إلى `Role::Follower`.
    /// - امنح الصوت فقط إذا تحقق شرط الصوت الواحد في الدورة (`voted_for.is_none() || voted_for == Some(args.candidate_id)`)
    ///   وشرط حداثة السجل (`last_log_term` ثم `last_log_index`).
    pub fn handle_request_vote(&mut self, _args: &RequestVoteArgs) -> RequestVoteReply {
        todo!("نفّذ قواعد RequestVote (مقارنة الدورة، حداثة السجل، وصوت واحد لكل دورة)")
    }

    /// عالج رد `RequestVoteReply` من العقدة `from`:
    /// - إذا كان `reply.term > self.current_term`: تنحَّ إلى `Role::Follower` وحدّث الدورة وصفّر `voted_for`
    ///   و`votes_received` وأعد `false`.
    /// - إذا لم تعد العقدة `Role::Candidate` أو كان `reply.term != self.current_term`: أعد `false`.
    /// - إذا كان `reply.vote_granted`: أضف `from` إلى `votes_received`.
    /// - لا تتحوّل إلى `Role::Leader` إلا عند بلوغ الأغلبية الصارمة (`votes_received.len() > cluster_size / 2`).
    pub fn handle_request_vote_reply(&mut self, _from: NodeId, _reply: &RequestVoteReply) -> bool {
        todo!("تحقّق من الدورة واجمع الأصوات ولا تترقَّ إلى Leader إلا بأغلبية صارمة > N/2")
    }
}

/// محاكاة انتخاب Raft حتمية ببذرة `_seed` عبر `_rounds` جولات لعنقود من `_nodes` عقدة باستخدام [`ElectionVoter`].
///
/// - إذا كان `_nodes < 3` أو `_rounds == 0`، أعد `Vec::new()`.
/// - أنشئ `_nodes` من [`ElectionVoter`] و[`ElectionSafetyTracker`].
/// - في كل جولة (`0.._rounds`):
///   - اختر مرشّحًا أو مرشّحَين متنافسَين حتميًا عبر `next_splitmix64(&mut rng)` (لإنتاج حالات فوز بالأغلبية
///     وحالات تصويت منقسم `Split Vote`).
///   - يبدأ كل مرشّح جولة عبر `start_election()` ويُرسل `RequestVoteArgs` إلى الأقران عبر `handle_request_vote`
///     ثم يستقبل الردود عبر `handle_request_vote_reply`.
///   - إذا بلغ مرشّح الأغلبية الصارمة (`> _nodes / 2`) وأصبح `Role::Leader`، سجّله في `ElectionSafetyTracker`
///     وأضف `(term, leader_id)` إلى الأثر (أما في حالة التصويت المنقسم فلا يُنتخَب قائد).
/// - أعد متجه `(term, leader_id)` بترتيب تصاعدي صارم للدورات.
pub fn seeded_dst_election_trace(_seed: u64, _nodes: usize, _rounds: usize) -> Vec<(u64, usize)> {
    todo!("نفّذ محاكاة انتخاب Raft الحتمية عبر ElectionVoter و ElectionSafetyTracker")
}

#[cfg(test)]
#[path = "consensus_tests.rs"]
mod tests;
