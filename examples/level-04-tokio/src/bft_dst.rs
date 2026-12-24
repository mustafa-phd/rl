//! محاكي إجماع بيزنطي حتمي بأسلوب **HotStuff** ذي المرحلتين (`Prepare` و `Commit`)
//! مع شهادات النصاب (`QuorumCertificate`) وكاشف الازدواجية (`EquivocationDetector`) بصفر تبعيات خارجية.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

pub use crate::dst_primitives::{NodeSet as SignerSet, NodeSetError as SignerSetError};

/// معرّف فريد لنسخة (Replica) في عنقود BFT يمنع الخلط الصامت مع [`View`] و[`BlockId`] وقت الترجمة.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReplicaId(usize);

impl ReplicaId {
    /// بناء معرّف نسخة من قيمة رقمية خام.
    pub const fn new(raw: usize) -> Self {
        Self(raw)
    }

    /// استخراج الفهرس الرقمي الخام للنسخة.
    pub const fn get(self) -> usize {
        self.0
    }
}

impl fmt::Display for ReplicaId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// رقم الجولة (View) في بروتوكول HotStuff يمنع الخلط الصامت مع [`BlockId`] وقت الترجمة.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct View(u64);

impl View {
    /// بناء رقم جولة من قيمة رقمية خام.
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    /// استخراج القيمة الرقمية الخام لرقم الجولة.
    pub const fn get(self) -> u64 {
        self.0
    }
}

impl fmt::Display for View {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// معرّف كتلة مقترَحة (يمثّل تجزئة الكتلة في المحاكي الحتمي) يمنع الخلط الصامت مع [`View`] وقت الترجمة.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BlockId(u64);

impl BlockId {
    /// بناء معرّف كتلة من قيمة رقمية خام.
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    /// استخراج القيمة الرقمية الخام لمعرّف الكتلة.
    pub const fn get(self) -> u64 {
        self.0
    }
}

impl fmt::Display for BlockId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl<const N: usize> TryFrom<[ReplicaId; N]> for SignerSet {
    type Error = SignerSetError;

    fn try_from(replicas: [ReplicaId; N]) -> Result<Self, Self::Error> {
        let mut set = Self::new();
        for replica in replicas {
            let raw = replica.get();
            if raw >= Self::MAX_NODES {
                return Err(SignerSetError::NodeOutOfRange {
                    node: raw,
                    max_nodes: Self::MAX_NODES,
                });
            }
            set.insert(raw);
        }
        Ok(set)
    }
}

/// أخطاء تهيئة نسخة أو عنقود BFT الحتمي.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum BftConfigError {
    #[error("node_count ({node_count}) must be within {min_nodes}..={max_nodes}")]
    InvalidNodeCount {
        node_count: usize,
        min_nodes: usize,
        max_nodes: usize,
    },
    #[error("replica id {replica} is out of range for node_count {node_count}")]
    ReplicaOutOfRange {
        replica: ReplicaId,
        node_count: usize,
    },
    #[error("quorum_size ({quorum_size}) must be within 1..={node_count}")]
    InvalidQuorumSize {
        quorum_size: usize,
        node_count: usize,
    },
}

/// يحسب `(quorum, max_byzantine_faults)` وفق معادلة BFT العامة (`f = (n - 1) / 3` و `quorum = n - f`).
/// يعيد `None` إذا كان `n < 4` لأن تحمّل عقدة بيزنطية واحدة يتطلب `3f + 1 = 4` عقد على الأقل.
pub fn bft_quorum(n: usize) -> Option<(usize, usize)> {
    if n < 4 {
        return None;
    }
    let f = (n - 1) / 3;
    let quorum = n - f;
    Some((quorum, f))
}

/// مرحلتا التصويت في محاكي HotStuff الثنائي المرحلة.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Phase {
    Prepare,
    Commit,
}

/// مقترح كتلة من قائد الجولة، مع شهادة تبرير اختيارية (`justify_qc`) لقاعدة `safeNode` عبر الجولات.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proposal {
    pub view: View,
    pub block_id: BlockId,
    pub payload: Arc<str>,
    pub justify_qc: Option<QuorumCertificate>,
}

/// صوت نسخة واحدة في مرحلة وجولة محددتَين.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Vote {
    pub view: View,
    pub phase: Phase,
    pub block_id: BlockId,
    pub voter: ReplicaId,
}

/// شهادة نصاب (`QC`) تُثبت حصول كتلة في `(view, phase)` على `>= quorum` من الأصوات المتميزة.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuorumCertificate {
    pub view: View,
    pub phase: Phase,
    pub block_id: BlockId,
    pub signers: SignerSet,
}

impl QuorumCertificate {
    /// يتحقّق من تطابق المرحلة، وصلاحية جميع الموقّعين كأعضاء في العنقود (`signer < node_count`)،
    /// واكتمال نصاب الموقّعين المتميزين (`SignerSet` يمنع التكرار تلقائيًا).
    ///
    /// ملاحظة: يتعمّد هذا المحاكي إغفال التحقق التشفيري من التواقيع (مثل BLS/Ed25519)
    /// ويركّز على ثوابت النصاب وقواعد البروتوكول الحتمية.
    pub fn is_valid(&self, expected_phase: Phase, quorum_size: usize, node_count: usize) -> bool {
        quorum_size > 0
            && node_count <= SignerSet::MAX_NODES
            && self.phase == expected_phase
            && self.signers.len() >= quorum_size
            && self.signers.all_within(node_count)
    }
}

/// دليل تشفيري/منطقي على ازدواجية التصويت (Equivocation): نفس النسخة صوّتت لكتلتين مختلفتين
/// في نفس `(view, phase)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EquivocationEvidence {
    pub replica: ReplicaId,
    pub view: View,
    pub phase: Phase,
    pub first_block: BlockId,
    pub second_block: BlockId,
}

/// كاشف ازدواجية حتمي يرصد كل نسخة تصوّت لكتلتين متعارضتين في نفس `(view, phase)`.
#[derive(Debug, Clone, Default)]
pub struct EquivocationDetector {
    seen_votes: BTreeMap<(ReplicaId, View, Phase), BlockId>,
    evidences: Vec<EquivocationEvidence>,
    flagged_byzantine: BTreeSet<ReplicaId>,
}

impl EquivocationDetector {
    pub fn new() -> Self {
        Self::default()
    }

    /// يفحص صوتًا واردًا ويعيد `Some(EquivocationEvidence)` فور رصد تصويت متعارض.
    pub fn observe(&mut self, vote: &Vote) -> Option<EquivocationEvidence> {
        let key = (vote.voter, vote.view, vote.phase);
        if let Some(&first_block) = self.seen_votes.get(&key) {
            if first_block != vote.block_id {
                let evidence = EquivocationEvidence {
                    replica: vote.voter,
                    view: vote.view,
                    phase: vote.phase,
                    first_block,
                    second_block: vote.block_id,
                };
                self.flagged_byzantine.insert(vote.voter);
                self.evidences.push(evidence);
                return Some(evidence);
            }
            return None;
        }
        self.seen_votes.insert(key, vote.block_id);
        None
    }

    pub fn evidences(&self) -> &[EquivocationEvidence] {
        &self.evidences
    }

    pub fn flagged_byzantine(&self) -> &BTreeSet<ReplicaId> {
        &self.flagged_byzantine
    }
}

/// سلوك النسخة في المحاكي: صادقة تتبع قواعد HotStuff أو بيزنطية تُرسل أصواتًا متعارضة.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplicaBehavior {
    Honest,
    ByzantineEquivocator,
}

/// حالة نسخة واحدة في محاكي HotStuff.
#[derive(Debug, Clone)]
pub struct BftReplica {
    pub id: ReplicaId,
    pub behavior: ReplicaBehavior,
    quorum_size: usize,
    node_count: usize,
    pub locked_qc: Option<QuorumCertificate>,
    voted_in: BTreeMap<(View, Phase), BlockId>,
    pub committed: BTreeMap<View, BlockId>,
}

impl BftReplica {
    pub fn try_new(
        id: ReplicaId,
        behavior: ReplicaBehavior,
        quorum_size: usize,
        node_count: usize,
    ) -> Result<Self, BftConfigError> {
        if !(1..=SignerSet::MAX_NODES).contains(&node_count) {
            return Err(BftConfigError::InvalidNodeCount {
                node_count,
                min_nodes: 1,
                max_nodes: SignerSet::MAX_NODES,
            });
        }
        if id.get() >= node_count {
            return Err(BftConfigError::ReplicaOutOfRange {
                replica: id,
                node_count,
            });
        }
        if quorum_size == 0 || quorum_size > node_count {
            return Err(BftConfigError::InvalidQuorumSize {
                quorum_size,
                node_count,
            });
        }
        Ok(Self {
            id,
            behavior,
            quorum_size,
            node_count,
            locked_qc: None,
            voted_in: BTreeMap::new(),
            committed: BTreeMap::new(),
        })
    }

    pub fn quorum_size(&self) -> usize {
        self.quorum_size
    }

    pub fn node_count(&self) -> usize {
        self.node_count
    }

    /// تصوّت النسخة الصادقة لكتلة واحدة على الأكثر في كل `(view, phase)` وفق قاعدة HotStuff `safeNode`:
    /// - ترفض الجولات المتقادمة (`view < locked_qc.view`).
    /// - تتحقّق أن أي `justify_qc` مُرفَقة تخص الكتلة المقترحة نفسها (`qc.block_id == block_id`).
    /// - عند تعارض الكتلة مع `locked_qc` في `view >= locked_qc.view`، لا تصوّت إلا بوجود `justify_qc`
    ///   صالحة من مرحلة `Prepare` بنصاب مكتمل وجولة أعلى (`locked_qc.view < justify_qc.view < view`)
    ///   وتطابق الكتلة المقترحة (`justify_qc.block_id == block_id`).
    pub fn vote_prepare(
        &mut self,
        view: View,
        block_id: BlockId,
        justify_qc: Option<&QuorumCertificate>,
    ) -> Option<Vote> {
        if self.behavior == ReplicaBehavior::Honest {
            if let Some(qc) = justify_qc
                && qc.block_id != block_id
            {
                return None;
            }
            if let Some(ref lock) = self.locked_qc {
                if view < lock.view {
                    return None;
                }
                if block_id != lock.block_id {
                    let unlocked = justify_qc.is_some_and(|qc| {
                        qc.is_valid(Phase::Prepare, self.quorum_size, self.node_count)
                            && qc.view > lock.view
                            && qc.view < view
                            && qc.block_id == block_id
                    });
                    if !unlocked {
                        return None;
                    }
                }
            }
            let key = (view, Phase::Prepare);
            if let Some(&existing) = self.voted_in.get(&key) {
                if existing != block_id {
                    return None;
                }
            } else {
                self.voted_in.insert(key, block_id);
            }
        }
        Some(Vote {
            view,
            phase: Phase::Prepare,
            block_id,
            voter: self.id,
        })
    }

    /// تُقفل النسخة على شهادة `Prepare` صالحة رتيبًا (لا تتراجع لجولة أقدم) وتُصدر صوت `Commit`
    /// لكتلة واحدة فقط في الجولة.
    pub fn vote_commit(&mut self, prepare_qc: &QuorumCertificate) -> Option<Vote> {
        if !prepare_qc.is_valid(Phase::Prepare, self.quorum_size, self.node_count) {
            return None;
        }
        if self.behavior == ReplicaBehavior::Honest {
            if let Some(ref current_lock) = self.locked_qc
                && (prepare_qc.view < current_lock.view
                    || (prepare_qc.view == current_lock.view
                        && prepare_qc.block_id != current_lock.block_id))
            {
                return None;
            }
            let key = (prepare_qc.view, Phase::Commit);
            if let Some(&existing) = self.voted_in.get(&key) {
                if existing != prepare_qc.block_id {
                    return None;
                }
            } else {
                self.voted_in.insert(key, prepare_qc.block_id);
            }
            let should_advance_lock = self
                .locked_qc
                .as_ref()
                .is_none_or(|current_lock| prepare_qc.view > current_lock.view);
            if should_advance_lock {
                self.locked_qc = Some(*prepare_qc);
            }
        }
        Some(Vote {
            view: prepare_qc.view,
            phase: Phase::Commit,
            block_id: prepare_qc.block_id,
            voter: self.id,
        })
    }

    /// تُثبّت النسخة الالتزام بالكتلة عند استلام شهادة `Commit` صالحة ومكتملة النصاب.
    pub fn observe_commit_qc(&mut self, commit_qc: &QuorumCertificate) {
        if commit_qc.is_valid(Phase::Commit, self.quorum_size, self.node_count) {
            self.committed.insert(commit_qc.view, commit_qc.block_id);
        }
    }
}

/// نتيجة تنفيذ جولة HotStuff في المحاكي الحتمي.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewOutcome {
    pub view: View,
    pub prepare_qcs: Vec<QuorumCertificate>,
    pub commit_qcs: Vec<QuorumCertificate>,
    pub equivocations: Vec<EquivocationEvidence>,
    pub safety_preserved: bool,
}

/// عنقود محاكاة حتمي لإجماع HotStuff ثنائي المرحلة (`Prepare` -> `Commit`).
#[derive(Debug, Clone)]
pub struct BftCluster {
    replicas: Vec<BftReplica>,
    quorum_size: usize,
    detector: EquivocationDetector,
}

impl BftCluster {
    pub const MIN_NODES: usize = 4;

    /// ينشئ عنقودًا من `node_count` عقدة بتحديد مجموعة العقد البيزنطية وحجم النصاب المطلوب.
    pub fn try_new(
        node_count: usize,
        byzantine_nodes: BTreeSet<ReplicaId>,
        quorum_size: usize,
    ) -> Result<Self, BftConfigError> {
        if !(Self::MIN_NODES..=SignerSet::MAX_NODES).contains(&node_count) {
            return Err(BftConfigError::InvalidNodeCount {
                node_count,
                min_nodes: Self::MIN_NODES,
                max_nodes: SignerSet::MAX_NODES,
            });
        }
        if quorum_size == 0 || quorum_size > node_count {
            return Err(BftConfigError::InvalidQuorumSize {
                quorum_size,
                node_count,
            });
        }
        if let Some(&invalid_id) = byzantine_nodes.iter().find(|id| id.get() >= node_count) {
            return Err(BftConfigError::ReplicaOutOfRange {
                replica: invalid_id,
                node_count,
            });
        }
        let mut replicas = Vec::with_capacity(node_count);
        for raw_id in 0..node_count {
            let id = ReplicaId::new(raw_id);
            let behavior = if byzantine_nodes.contains(&id) {
                ReplicaBehavior::ByzantineEquivocator
            } else {
                ReplicaBehavior::Honest
            };
            replicas.push(BftReplica::try_new(id, behavior, quorum_size, node_count)?);
        }
        Ok(Self {
            replicas,
            quorum_size,
            detector: EquivocationDetector::new(),
        })
    }

    /// ينشئ عنقودًا بالنصاب القياسي `n - (n - 1) / 3`.
    pub fn try_with_standard_quorum(
        node_count: usize,
        byzantine_nodes: BTreeSet<ReplicaId>,
    ) -> Result<Self, BftConfigError> {
        let Some((quorum_size, _)) = bft_quorum(node_count) else {
            return Err(BftConfigError::InvalidNodeCount {
                node_count,
                min_nodes: Self::MIN_NODES,
                max_nodes: SignerSet::MAX_NODES,
            });
        };
        Self::try_new(node_count, byzantine_nodes, quorum_size)
    }

    pub fn quorum_size(&self) -> usize {
        self.quorum_size
    }

    pub fn replicas(&self) -> &[BftReplica] {
        &self.replicas
    }

    pub fn replica(&self, id: ReplicaId) -> Option<&BftReplica> {
        self.replicas.get(id.get())
    }

    pub fn detector(&self) -> &EquivocationDetector {
        &self.detector
    }

    fn record_vote(
        detector: &mut EquivocationDetector,
        signers: &mut SignerSet,
        equivocations: &mut Vec<EquivocationEvidence>,
        vote: &Vote,
    ) {
        if let Some(ev) = detector.observe(vote) {
            equivocations.push(ev);
        }
        signers.insert(vote.voter.get());
    }

    /// يُشغّل جولة صادقة يقترح فيها القائد كتلة واحدة لجميع النسخ الصادقة.
    pub fn run_honest_view(&mut self, proposal: &Proposal) -> ViewOutcome {
        let mut prepare_signers = SignerSet::new();
        let mut new_equivocations = Vec::new();

        for replica in &mut self.replicas {
            if replica.behavior == ReplicaBehavior::Honest
                && let Some(vote) = replica.vote_prepare(
                    proposal.view,
                    proposal.block_id,
                    proposal.justify_qc.as_ref(),
                )
            {
                Self::record_vote(
                    &mut self.detector,
                    &mut prepare_signers,
                    &mut new_equivocations,
                    &vote,
                );
            }
        }

        let mut prepare_qcs = Vec::new();
        let mut commit_qcs = Vec::new();

        if prepare_signers.len() >= self.quorum_size {
            let prepare_qc = QuorumCertificate {
                view: proposal.view,
                phase: Phase::Prepare,
                block_id: proposal.block_id,
                signers: prepare_signers,
            };
            let mut commit_signers = SignerSet::new();
            for replica in &mut self.replicas {
                if replica.behavior == ReplicaBehavior::Honest
                    && let Some(vote) = replica.vote_commit(&prepare_qc)
                {
                    Self::record_vote(
                        &mut self.detector,
                        &mut commit_signers,
                        &mut new_equivocations,
                        &vote,
                    );
                }
            }
            prepare_qcs.push(prepare_qc);

            if commit_signers.len() >= self.quorum_size {
                let commit_qc = QuorumCertificate {
                    view: proposal.view,
                    phase: Phase::Commit,
                    block_id: proposal.block_id,
                    signers: commit_signers,
                };
                for replica in &mut self.replicas {
                    replica.observe_commit_qc(&commit_qc);
                }
                commit_qcs.push(commit_qc);
            }
        }

        ViewOutcome {
            view: proposal.view,
            prepare_qcs,
            commit_qcs,
            equivocations: new_equivocations,
            safety_preserved: true,
        }
    }

    /// يُنفّذ تسلسلًا متعدد الجولات من المقترحات الصادقة بالترتيب (مع تمرير `justify_qc` لكل جولة).
    pub fn run_view_sequence(&mut self, proposals: &[Proposal]) -> Vec<ViewOutcome> {
        proposals
            .iter()
            .map(|proposal| self.run_honest_view(proposal))
            .collect()
    }

    /// يُحاكي هجوم ازدواجية من قائد بيزنطي يرسل `block_a` إلى المجموعة `honest_split_a`
    /// ويرسل `block_b` إلى المجموعة `honest_split_b`، بينما تُصوّت جميع النسخ البيزنطية لكلا الكتلتين.
    pub fn run_equivocating_view(
        &mut self,
        view: View,
        block_a: BlockId,
        block_b: BlockId,
        honest_split_a: &[ReplicaId],
        honest_split_b: &[ReplicaId],
    ) -> ViewOutcome {
        let empty_payload: Arc<str> = Arc::from("");
        let proposal_a = Proposal {
            view,
            block_id: block_a,
            payload: Arc::clone(&empty_payload),
            justify_qc: None,
        };
        let proposal_b = Proposal {
            view,
            block_id: block_b,
            payload: empty_payload,
            justify_qc: None,
        };
        self.run_equivocating_proposals(&proposal_a, &proposal_b, honest_split_a, honest_split_b)
    }

    /// يُحاكي هجوم ازدواجية بمقترحَين كاملَين (مع `justify_qc` اختياري لكل فرع) في نفس الجولة.
    pub fn run_equivocating_proposals(
        &mut self,
        proposal_a: &Proposal,
        proposal_b: &Proposal,
        honest_split_a: &[ReplicaId],
        honest_split_b: &[ReplicaId],
    ) -> ViewOutcome {
        assert_eq!(
            proposal_a.view, proposal_b.view,
            "equivocating proposals must target the same view"
        );
        let view = proposal_a.view;
        let blocks = [proposal_a.block_id, proposal_b.block_id];
        assert_ne!(
            blocks[0], blocks[1],
            "equivocation requires two distinct blocks"
        );

        let mut prepare_votes = [SignerSet::new(); 2];
        let mut new_equivocations = Vec::new();

        // المرحلة 1 (Prepare): الصادقة تصوّت لكتلة واحدة فقط؛ البيزنطية تصوّت لكلا الكتلتين
        for &id in honest_split_a {
            if let Some(replica) = self.replicas.get_mut(id.get())
                && let Some(vote) =
                    replica.vote_prepare(view, blocks[0], proposal_a.justify_qc.as_ref())
            {
                Self::record_vote(
                    &mut self.detector,
                    &mut prepare_votes[0],
                    &mut new_equivocations,
                    &vote,
                );
            }
        }
        for &id in honest_split_b {
            if let Some(replica) = self.replicas.get_mut(id.get())
                && let Some(vote) =
                    replica.vote_prepare(view, blocks[1], proposal_b.justify_qc.as_ref())
            {
                Self::record_vote(
                    &mut self.detector,
                    &mut prepare_votes[1],
                    &mut new_equivocations,
                    &vote,
                );
            }
        }

        let proposals = [proposal_a, proposal_b];
        for replica in &mut self.replicas {
            if replica.behavior == ReplicaBehavior::ByzantineEquivocator {
                for (slot, proposal) in proposals.iter().enumerate() {
                    if let Some(vote) =
                        replica.vote_prepare(view, proposal.block_id, proposal.justify_qc.as_ref())
                    {
                        Self::record_vote(
                            &mut self.detector,
                            &mut prepare_votes[slot],
                            &mut new_equivocations,
                            &vote,
                        );
                    }
                }
            }
        }

        let mut prepare_qcs = Vec::new();
        for (slot, &block_id) in blocks.iter().enumerate() {
            let signers = prepare_votes[slot];
            if signers.len() >= self.quorum_size {
                prepare_qcs.push(QuorumCertificate {
                    view,
                    phase: Phase::Prepare,
                    block_id,
                    signers,
                });
            }
        }

        // المرحلة 2 (Commit): كل مجموعة صادقة تستلم Prepare QC الخاص بها وتصوّت Commit
        let mut commit_votes = [SignerSet::new(); 2];
        for qc in &prepare_qcs {
            let (slot, targets) = if qc.block_id == blocks[0] {
                (0, honest_split_a)
            } else {
                (1, honest_split_b)
            };
            for &id in targets {
                if let Some(replica) = self.replicas.get_mut(id.get())
                    && let Some(vote) = replica.vote_commit(qc)
                {
                    Self::record_vote(
                        &mut self.detector,
                        &mut commit_votes[slot],
                        &mut new_equivocations,
                        &vote,
                    );
                }
            }
            for replica in &mut self.replicas {
                if replica.behavior == ReplicaBehavior::ByzantineEquivocator
                    && let Some(vote) = replica.vote_commit(qc)
                {
                    Self::record_vote(
                        &mut self.detector,
                        &mut commit_votes[slot],
                        &mut new_equivocations,
                        &vote,
                    );
                }
            }
        }

        let mut commit_qcs = Vec::new();
        for (slot, &block_id) in blocks.iter().enumerate() {
            let signers = commit_votes[slot];
            if signers.len() >= self.quorum_size {
                let qc = QuorumCertificate {
                    view,
                    phase: Phase::Commit,
                    block_id,
                    signers,
                };
                let targets = if slot == 0 {
                    honest_split_a
                } else {
                    honest_split_b
                };
                for &id in targets {
                    if let Some(replica) = self.replicas.get_mut(id.get()) {
                        replica.observe_commit_qc(&qc);
                    }
                }
                commit_qcs.push(qc);
            }
        }

        let safety_preserved = commit_qcs.len() <= 1;
        ViewOutcome {
            view,
            prepare_qcs,
            commit_qcs,
            equivocations: new_equivocations,
            safety_preserved,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn r(id: usize) -> ReplicaId {
        ReplicaId::new(id)
    }

    const fn v(view: u64) -> View {
        View::new(view)
    }

    const fn b(block: u64) -> BlockId {
        BlockId::new(block)
    }

    #[test]
    fn bft_quorum_math_matches_3f_plus_1() {
        assert_eq!(bft_quorum(3), None);
        assert_eq!(bft_quorum(4), Some((3, 1)));
        assert_eq!(bft_quorum(5), Some((4, 1)));
        assert_eq!(bft_quorum(6), Some((5, 1)));
        assert_eq!(bft_quorum(7), Some((5, 2)));
        assert_eq!(bft_quorum(10), Some((7, 3)));
    }

    #[test]
    fn honest_view_commits_through_prepare_and_commit_qcs() {
        let mut cluster =
            BftCluster::try_with_standard_quorum(4, BTreeSet::from([r(3)])).expect("valid cluster");
        let proposal = Proposal {
            view: v(1),
            block_id: b(101),
            payload: Arc::from("tx:mint:100"),
            justify_qc: None,
        };

        let outcome = cluster.run_honest_view(&proposal);
        assert!(outcome.safety_preserved);
        assert_eq!(outcome.prepare_qcs.len(), 1);
        assert_eq!(outcome.commit_qcs.len(), 1);
        assert_eq!(outcome.commit_qcs[0].block_id, b(101));
        assert!(outcome.equivocations.is_empty());

        for id in 0..3 {
            assert_eq!(cluster.replicas()[id].committed.get(&v(1)), Some(&b(101)));
        }
    }

    #[test]
    fn safety_holds_under_byzantine_equivocation_when_f_less_than_n_div_3() {
        // n = 4, f = 1 (< 4 / 3), quorum = 3: يستحيل تشكيل شهادتَي التزام متعارضتين
        let mut c4 =
            BftCluster::try_with_standard_quorum(4, BTreeSet::from([r(3)])).expect("valid n=4");
        let out4 = c4.run_equivocating_view(v(1), b(0xAA), b(0xBB), &[r(0), r(1)], &[r(2)]);
        assert!(
            out4.safety_preserved,
            "BFT safety must hold for n=4 with f=1 < n/3"
        );
        assert!(
            out4.commit_qcs.len() <= 1,
            "at most one block may commit in a view when f < n/3"
        );
        assert_eq!(out4.commit_qcs[0].block_id, b(0xAA));
        assert!(c4.detector().flagged_byzantine().contains(&r(3)));

        // n = 7, f = 2 (< 7 / 3), quorum = 5: تقاطع أي نصابين يحتوي على عقدة صادقة واحدة على الأقل
        let mut c7 = BftCluster::try_with_standard_quorum(7, BTreeSet::from([r(5), r(6)]))
            .expect("valid n=7");
        let out7 =
            c7.run_equivocating_view(v(1), b(0x11), b(0x22), &[r(0), r(1), r(2)], &[r(3), r(4)]);
        assert!(
            out7.safety_preserved,
            "BFT safety must hold for n=7 with f=2 < n/3"
        );
        assert_eq!(out7.commit_qcs.len(), 1);
        assert_eq!(out7.commit_qcs[0].block_id, b(0x11));
        assert_eq!(
            c7.detector().flagged_byzantine(),
            &BTreeSet::from([r(5), r(6)])
        );
    }

    #[test]
    fn safety_violated_when_byzantine_faults_reach_n_div_3() {
        // n = 4 مع f = 2 عقد بيزنطية (>= n/3) ونصاب 3: تشهد النسختان البيزنطيتان للكتلتين معًا
        // فتحصل block_a على {0, 2, 3} و block_b على {1, 2, 3} -> التزام متعارض (Split-Brain)!
        let mut c4 = BftCluster::try_with_standard_quorum(4, BTreeSet::from([r(2), r(3)]))
            .expect("valid n=4");
        let out4 = c4.run_equivocating_view(v(1), b(0xAA), b(0xBB), &[r(0)], &[r(1)]);
        assert!(
            !out4.safety_preserved,
            "BFT safety MUST break when f=2 >= n/3 for n=4"
        );
        assert_eq!(out4.prepare_qcs.len(), 2);
        assert_eq!(out4.commit_qcs.len(), 2);
        assert_eq!(c4.replicas()[0].committed.get(&v(1)), Some(&b(0xAA)));
        assert_eq!(c4.replicas()[1].committed.get(&v(1)), Some(&b(0xBB)));
        assert_eq!(
            c4.detector().flagged_byzantine(),
            &BTreeSet::from([r(2), r(3)])
        );

        // n = 6 مع f = 2 (>= 6 / 3) ونصاب n - 2 = 4: {0, 1, 4, 5} ضد {2, 3, 4, 5}
        let mut c6 = BftCluster::try_new(6, BTreeSet::from([r(4), r(5)]), 4).expect("valid n=6");
        let out6 = c6.run_equivocating_view(v(2), b(0x10), b(0x20), &[r(0), r(1)], &[r(2), r(3)]);
        assert!(
            !out6.safety_preserved,
            "BFT safety MUST break when f=2 >= n/3 for n=6 with quorum=4"
        );
        assert_eq!(out6.commit_qcs.len(), 2);
    }

    #[test]
    fn equivocation_detection_is_deterministic() {
        let run = || {
            let mut cluster = BftCluster::try_with_standard_quorum(4, BTreeSet::from([r(3)]))
                .expect("valid cluster");
            cluster.run_equivocating_view(v(5), b(1000), b(2000), &[r(0), r(1)], &[r(2)])
        };
        let a = run();
        let b_out = run();
        assert_eq!(a, b_out);
        assert!(!a.equivocations.is_empty());
        assert_eq!(a.equivocations[0].replica, r(3));
        assert_eq!(a.equivocations[0].first_block, b(1000));
        assert_eq!(a.equivocations[0].second_block, b(2000));
    }

    #[test]
    fn cross_view_lock_rejects_conflicting_proposal_without_higher_justify_qc() {
        let mut cluster =
            BftCluster::try_with_standard_quorum(4, BTreeSet::from([r(3)])).expect("valid cluster");
        let v1_proposal = Proposal {
            view: v(1),
            block_id: b(0xAA),
            payload: Arc::from("tx:lock:a"),
            justify_qc: None,
        };

        let out_v1 = cluster.run_honest_view(&v1_proposal);
        assert_eq!(out_v1.commit_qcs.len(), 1);
        let lock_qc_v1 = out_v1.prepare_qcs[0];
        for id in 0..3 {
            assert_eq!(cluster.replicas()[id].locked_qc, Some(lock_qc_v1));
        }

        // مقترح متعارض في جولة أعلى بدون justify_qc يُرفض من جميع النسخ الصادقة المقفولة
        let v2_no_justify = Proposal {
            view: v(2),
            block_id: b(0xBB),
            payload: Arc::from("tx:conflict:b"),
            justify_qc: None,
        };
        let out_v2_none = cluster.run_honest_view(&v2_no_justify);
        assert!(out_v2_none.prepare_qcs.is_empty());
        assert!(out_v2_none.commit_qcs.is_empty());

        // justify_qc قديمة بنفس جولة القفل (view == lock.view) لا تكسر القفل
        let v2_stale_justify = Proposal {
            view: v(2),
            block_id: b(0xBB),
            payload: Arc::from("tx:conflict:b"),
            justify_qc: Some(lock_qc_v1),
        };
        let out_v2_stale = cluster.run_honest_view(&v2_stale_justify);
        assert!(out_v2_stale.prepare_qcs.is_empty());
        assert!(out_v2_stale.commit_qcs.is_empty());

        // justify_qc ناقصة النصاب أو من مرحلة Commit لا تكسر القفل في جولة 3
        let under_quorum_qc = QuorumCertificate {
            view: v(2),
            phase: Phase::Prepare,
            block_id: b(0xBB),
            signers: SignerSet::try_from([r(0), r(1)]).unwrap(),
        };
        let wrong_phase_qc = QuorumCertificate {
            view: v(2),
            phase: Phase::Commit,
            block_id: b(0xBB),
            signers: SignerSet::try_from([r(0), r(1), r(2)]).unwrap(),
        };
        let rejected = cluster.run_view_sequence(&[
            Proposal {
                view: v(3),
                block_id: b(0xBB),
                payload: Arc::from("under-quorum"),
                justify_qc: Some(under_quorum_qc),
            },
            Proposal {
                view: v(3),
                block_id: b(0xBB),
                payload: Arc::from("wrong-phase"),
                justify_qc: Some(wrong_phase_qc),
            },
            // جولة أقدم من locked_qc.view تُرفض حتى لنفس الكتلة
            Proposal {
                view: v(0),
                block_id: b(0xAA),
                payload: Arc::from("stale-view"),
                justify_qc: None,
            },
        ]);
        for out in rejected {
            assert!(out.prepare_qcs.is_empty());
            assert!(out.commit_qcs.is_empty());
        }

        // حتى مع ازدواجية القائد البيزنطي في جولة 2، ترفض النسخ الصادقة المقفولة الكتلتين المتعارضتين
        let out_equiv =
            cluster.run_equivocating_view(v(2), b(0xBB), b(0xCC), &[r(0), r(1)], &[r(2)]);
        assert!(out_equiv.safety_preserved);
        assert!(out_equiv.prepare_qcs.is_empty());
        assert!(out_equiv.commit_qcs.is_empty());
    }

    #[test]
    fn higher_view_prepare_justify_qc_unlocks_conflicting_proposal() {
        let mut cluster =
            BftCluster::try_with_standard_quorum(4, BTreeSet::from([r(3)])).expect("valid cluster");

        // جولة 1: تقفل النسخ الصادقة على الكتلة 0xAA عند view = 1
        let out_v1 = cluster.run_honest_view(&Proposal {
            view: v(1),
            block_id: b(0xAA),
            payload: Arc::from("tx:v1:a"),
            justify_qc: None,
        });
        assert_eq!(out_v1.commit_qcs.len(), 1);
        assert_eq!(cluster.replicas()[0].locked_qc.as_ref().unwrap().view, v(1));

        // جولة 3: شهادة Prepare QC صالحة من جولة 2 (> locked_qc.view = 1) بنصاب 3 تفكّ القفل وفق safeNode
        let higher_prepare_qc = QuorumCertificate {
            view: v(2),
            phase: Phase::Prepare,
            block_id: b(0xBB),
            signers: SignerSet::try_from([r(1), r(2), r(3)]).unwrap(),
        };
        let out_v3 = cluster.run_honest_view(&Proposal {
            view: v(3),
            block_id: b(0xBB),
            payload: Arc::from("tx:v3:b"),
            justify_qc: Some(higher_prepare_qc),
        });
        assert!(out_v3.safety_preserved);
        assert_eq!(out_v3.prepare_qcs.len(), 1);
        assert_eq!(out_v3.commit_qcs.len(), 1);
        assert_eq!(out_v3.commit_qcs[0].block_id, b(0xBB));

        for id in 0..3 {
            let replica = &cluster.replicas()[id];
            assert_eq!(replica.committed.get(&v(3)), Some(&b(0xBB)));
            let lock = replica
                .locked_qc
                .as_ref()
                .expect("replica must stay locked");
            assert_eq!(lock.view, v(3));
            assert_eq!(lock.block_id, b(0xBB));
        }
    }

    #[test]
    fn vote_commit_enforces_quorum_and_monotonic_locked_qc() {
        let mut replica =
            BftReplica::try_new(r(0), ReplicaBehavior::Honest, 3, 4).expect("valid replica");

        // شهادة Prepare ناقصة النصاب تُرفض ولا تُقفل النسخة
        let under_quorum_qc = QuorumCertificate {
            view: v(2),
            phase: Phase::Prepare,
            block_id: b(0x10),
            signers: SignerSet::try_from([r(0), r(1)]).unwrap(),
        };
        assert_eq!(replica.vote_commit(&under_quorum_qc), None);
        assert_eq!(replica.locked_qc, None);

        // شهادة من مرحلة Commit تُرفض في vote_commit
        let commit_phase_qc = QuorumCertificate {
            view: v(2),
            phase: Phase::Commit,
            block_id: b(0x10),
            signers: SignerSet::try_from([r(0), r(1), r(2)]).unwrap(),
        };
        assert_eq!(replica.vote_commit(&commit_phase_qc), None);
        assert_eq!(replica.locked_qc, None);

        // شهادة Prepare صالحة في الجولة 3 تُقفل النسخة عند view = 3
        let qc_v3 = QuorumCertificate {
            view: v(3),
            phase: Phase::Prepare,
            block_id: b(0x33),
            signers: SignerSet::try_from([r(0), r(1), r(2)]).unwrap(),
        };
        let vote_v3 = replica.vote_commit(&qc_v3).expect("valid v3 prepare QC");
        assert_eq!(vote_v3.view, v(3));
        assert_eq!(vote_v3.phase, Phase::Commit);
        assert_eq!(replica.locked_qc, Some(qc_v3));

        // شهادة Prepare صالحة من جولة أقدم (view = 1) تُرفض قبل تعديل voted_in أو locked_qc
        let older_qc_v1 = QuorumCertificate {
            view: v(1),
            phase: Phase::Prepare,
            block_id: b(0x11),
            signers: SignerSet::try_from([r(0), r(1), r(2)]).unwrap(),
        };
        assert_eq!(replica.vote_commit(&older_qc_v1), None);
        assert!(
            !replica.voted_in.contains_key(&(v(1), Phase::Commit)),
            "stale prepare_qc must not record a Commit vote in voted_in"
        );
        assert_eq!(
            replica.locked_qc,
            Some(qc_v3),
            "locked_qc must never downgrade to an older view"
        );

        // شهادة Prepare لكتلة مخالفة في نفس جولة القفل (view = 3) تُرفض أيضًا
        let conflicting_same_view_qc = QuorumCertificate {
            view: v(3),
            phase: Phase::Prepare,
            block_id: b(0x99),
            signers: SignerSet::try_from([r(0), r(1), r(2)]).unwrap(),
        };
        assert_eq!(replica.vote_commit(&conflicting_same_view_qc), None);
        assert_eq!(replica.locked_qc, Some(qc_v3));

        // شهادة Prepare صالحة في جولة أعلى (view = 4) تُقدّم locked_qc رتيبًا
        let qc_v4 = QuorumCertificate {
            view: v(4),
            phase: Phase::Prepare,
            block_id: b(0x44),
            signers: SignerSet::try_from([r(0), r(1), r(2)]).unwrap(),
        };
        assert!(replica.vote_commit(&qc_v4).is_some());
        assert_eq!(replica.locked_qc, Some(qc_v4));
    }

    #[test]
    fn safe_node_rejects_proposal_whose_block_does_not_match_justify_qc() {
        let mut cluster =
            BftCluster::try_with_standard_quorum(4, BTreeSet::from([r(3)])).expect("valid cluster");

        // جولة 1: تقفل النسخ الصادقة على الكتلة 0xAA عند view = 1
        let out_v1 = cluster.run_honest_view(&Proposal {
            view: v(1),
            block_id: b(0xAA),
            payload: Arc::from("tx:v1:a"),
            justify_qc: None,
        });
        assert_eq!(out_v1.commit_qcs.len(), 1);
        let lock_qc_v1 = out_v1.prepare_qcs[0];

        // هجوم خصومي: شهادة تبرير صالحة من جولة 2 للكتلة 0xCC بينما المقترح يطلب التصويت للكتلة 0xBB
        let mismatched_justify_qc = QuorumCertificate {
            view: v(2),
            phase: Phase::Prepare,
            block_id: b(0xCC),
            signers: SignerSet::try_from([r(1), r(2), r(3)]).unwrap(),
        };
        let adversarial_proposal = Proposal {
            view: v(3),
            block_id: b(0xBB),
            payload: Arc::from("tx:adversarial:mismatched"),
            justify_qc: Some(mismatched_justify_qc),
        };

        let out_v3 = cluster.run_honest_view(&adversarial_proposal);
        assert!(
            out_v3.prepare_qcs.is_empty(),
            "replicas must reject a proposal whose block_id differs from justify_qc.block_id"
        );
        assert!(out_v3.commit_qcs.is_empty());

        for id in 0..3 {
            let replica = &cluster.replicas()[id];
            assert_eq!(replica.locked_qc, Some(lock_qc_v1));
            assert_eq!(replica.committed.get(&v(3)), None);
        }

        // التحقق المباشر على نسخة منفردة أيضًا
        let mut replica =
            BftReplica::try_new(r(0), ReplicaBehavior::Honest, 3, 4).expect("valid replica");
        assert!(replica.vote_commit(&lock_qc_v1).is_some());
        assert_eq!(
            replica.vote_prepare(v(3), b(0xBB), Some(&mismatched_justify_qc)),
            None
        );
    }

    #[test]
    fn quorum_certificate_rejects_out_of_range_signers() {
        let forged_qc = QuorumCertificate {
            view: v(2),
            phase: Phase::Prepare,
            block_id: b(0xBB),
            signers: SignerSet::try_from([r(0), r(1), r(99)]).unwrap(),
        };
        assert!(!forged_qc.is_valid(Phase::Prepare, 3, 4));

        let valid_qc = QuorumCertificate {
            view: v(2),
            phase: Phase::Prepare,
            block_id: b(0xBB),
            signers: SignerSet::try_from([r(0), r(1), r(3)]).unwrap(),
        };
        assert!(valid_qc.is_valid(Phase::Prepare, 3, 4));

        let mut replica =
            BftReplica::try_new(r(0), ReplicaBehavior::Honest, 3, 4).expect("valid replica");
        assert_eq!(replica.vote_commit(&forged_qc), None);
        assert_eq!(replica.locked_qc, None);

        let forged_commit_qc = QuorumCertificate {
            view: v(2),
            phase: Phase::Commit,
            block_id: b(0xBB),
            signers: SignerSet::try_from([r(0), r(1), r(4)]).unwrap(),
        };
        replica.observe_commit_qc(&forged_commit_qc);
        assert!(replica.committed.is_empty());
    }

    #[test]
    fn delayed_older_view_prepare_qc_cannot_form_commit_quorum_after_higher_lock() {
        let mut cluster =
            BftCluster::try_with_standard_quorum(4, BTreeSet::from([r(3)])).expect("valid cluster");

        // شهادة Prepare صالحة من الجولة 1 تأخرت في الشبكة قبل وصولها لمرحلة Commit
        let delayed_prepare_qc_v1 = QuorumCertificate {
            view: v(1),
            phase: Phase::Prepare,
            block_id: b(0x11),
            signers: SignerSet::try_from([r(0), r(1), r(3)]).unwrap(),
        };
        assert!(delayed_prepare_qc_v1.is_valid(Phase::Prepare, cluster.quorum_size(), 4));

        // في الأثناء تقدّمت الجولة 2 وأقفلت جميع النسخ الصادقة على الكتلة 0x22
        let out_v2 = cluster.run_honest_view(&Proposal {
            view: v(2),
            block_id: b(0x22),
            payload: Arc::from("tx:v2:locked"),
            justify_qc: None,
        });
        assert_eq!(out_v2.commit_qcs.len(), 1);
        let lock_qc_v2 = out_v2.prepare_qcs[0];

        // وصول شهادة Prepare المتأخرة من الجولة 1 بعد الإقفال على الجولة 2
        let mut commit_signers_v1 = SignerSet::new();
        for replica in &mut cluster.replicas {
            let id = replica.id;
            let vote = replica.vote_commit(&delayed_prepare_qc_v1);
            if replica.behavior == ReplicaBehavior::Honest {
                assert_eq!(
                    vote, None,
                    "honest replica {id} locked on view 2 must refuse Commit vote for stale view 1"
                );
                assert!(
                    !replica.voted_in.contains_key(&(v(1), Phase::Commit)),
                    "honest replica {id} must not record a stale Commit vote"
                );
                assert_eq!(replica.locked_qc, Some(lock_qc_v2));
            }
            if let Some(vote) = vote {
                commit_signers_v1.insert(vote.voter.get());
            }
        }

        assert!(
            commit_signers_v1.len() < cluster.quorum_size(),
            "delayed view-1 Prepare QC must not reach Commit quorum after view-2 locks (got {} signers)",
            commit_signers_v1.len()
        );
        for id in 0..3 {
            let replica = &cluster.replicas()[id];
            assert_eq!(replica.committed.get(&v(1)), None);
            assert_eq!(replica.committed.get(&v(2)), Some(&b(0x22)));
        }
    }

    #[test]
    fn bft_value_types_implement_copy_and_send_sync() {
        fn assert_copy<T: Copy>() {}
        fn assert_send_sync<T: Send + Sync>() {}

        assert_copy::<ReplicaId>();
        assert_copy::<View>();
        assert_copy::<BlockId>();
        assert_copy::<Vote>();
        assert_copy::<SignerSet>();
        assert_copy::<QuorumCertificate>();
        assert_copy::<EquivocationEvidence>();

        assert_send_sync::<ReplicaId>();
        assert_send_sync::<View>();
        assert_send_sync::<BlockId>();
        assert_send_sync::<Vote>();
        assert_send_sync::<SignerSet>();
        assert_send_sync::<QuorumCertificate>();
        assert_send_sync::<EquivocationEvidence>();
        assert_send_sync::<BftReplica>();
        assert_send_sync::<BftCluster>();
    }

    #[test]
    fn signer_set_boundary_indices_and_out_of_range_guards() {
        let mut set = SignerSet::new();
        assert!(set.is_empty());
        assert_eq!(set.len(), 0);
        assert!(set.all_within(0));

        // الحدود الحرجة لقناع البتّات u128: 0 و 63 و 64 و 127
        for &idx in &[0usize, 63, 64, 127] {
            assert!(!set.contains(idx));
            assert!(set.insert(idx), "first insert of {idx} must return true");
            assert!(
                !set.insert(idx),
                "duplicate insert of {idx} must return false"
            );
            assert!(set.contains(idx));
        }
        assert!(!set.is_empty());
        assert_eq!(set.len(), 4);

        // القيم خارج النطاق (>= 128) تُرفض بأمان دون إزاحة خاطئة أو تغيير في المجموعة
        assert!(!set.insert(128));
        assert!(!set.insert(usize::MAX));
        assert!(!set.contains(128));
        assert!(!set.contains(usize::MAX));
        assert_eq!(set.len(), 4);

        // فحص all_within عند الحدود 64 و 127 و 128
        let low_half = SignerSet::try_from([r(0), r(63)]).unwrap();
        assert!(low_half.all_within(64));
        assert!(!low_half.all_within(63));

        let with_64 = SignerSet::try_from([r(0), r(63), r(64)]).unwrap();
        assert!(!with_64.all_within(64));
        assert!(with_64.all_within(65));

        assert!(!set.all_within(127));
        assert!(set.all_within(128));

        // التحقق من QuorumCertificate::is_valid عند الحد الأقصى 128 ورفض 129
        let qc = QuorumCertificate {
            view: v(1),
            phase: Phase::Prepare,
            block_id: b(7),
            signers: set,
        };
        assert!(qc.is_valid(Phase::Prepare, 4, 128));
        assert!(!qc.is_valid(Phase::Prepare, 4, 127));
        assert!(!qc.is_valid(Phase::Prepare, 4, 129));
    }

    #[test]
    fn signer_set_try_from_rejects_out_of_range_replica_without_panicking() {
        assert_eq!(
            SignerSet::try_from([r(128)]),
            Err(SignerSetError::NodeOutOfRange {
                node: 128,
                max_nodes: SignerSet::MAX_NODES,
            })
        );
        assert_eq!(
            SignerSet::try_from([r(0), r(127), r(255)]),
            Err(SignerSetError::NodeOutOfRange {
                node: 255,
                max_nodes: SignerSet::MAX_NODES,
            })
        );
        let valid =
            SignerSet::try_from([r(0), r(63), r(64), r(127)]).expect("boundary indices 0..128");
        assert_eq!(valid.len(), 4);
    }

    #[test]
    fn bft_constructors_return_typed_errors_for_invalid_configurations() {
        // BftReplica::try_new error variants
        assert_eq!(
            BftReplica::try_new(r(0), ReplicaBehavior::Honest, 1, 0).unwrap_err(),
            BftConfigError::InvalidNodeCount {
                node_count: 0,
                min_nodes: 1,
                max_nodes: SignerSet::MAX_NODES,
            }
        );
        assert_eq!(
            BftReplica::try_new(r(0), ReplicaBehavior::Honest, 86, SignerSet::MAX_NODES + 1)
                .unwrap_err(),
            BftConfigError::InvalidNodeCount {
                node_count: SignerSet::MAX_NODES + 1,
                min_nodes: 1,
                max_nodes: SignerSet::MAX_NODES,
            }
        );
        assert_eq!(
            BftReplica::try_new(r(4), ReplicaBehavior::Honest, 3, 4).unwrap_err(),
            BftConfigError::ReplicaOutOfRange {
                replica: r(4),
                node_count: 4,
            }
        );
        assert_eq!(
            BftReplica::try_new(r(0), ReplicaBehavior::Honest, 0, 4).unwrap_err(),
            BftConfigError::InvalidQuorumSize {
                quorum_size: 0,
                node_count: 4,
            }
        );
        assert_eq!(
            BftReplica::try_new(r(0), ReplicaBehavior::Honest, 5, 4).unwrap_err(),
            BftConfigError::InvalidQuorumSize {
                quorum_size: 5,
                node_count: 4,
            }
        );

        // BftCluster::try_new error variants
        assert_eq!(
            BftCluster::try_new(3, BTreeSet::new(), 3).unwrap_err(),
            BftConfigError::InvalidNodeCount {
                node_count: 3,
                min_nodes: BftCluster::MIN_NODES,
                max_nodes: SignerSet::MAX_NODES,
            }
        );
        assert_eq!(
            BftCluster::try_new(SignerSet::MAX_NODES + 1, BTreeSet::new(), 86).unwrap_err(),
            BftConfigError::InvalidNodeCount {
                node_count: SignerSet::MAX_NODES + 1,
                min_nodes: BftCluster::MIN_NODES,
                max_nodes: SignerSet::MAX_NODES,
            }
        );
        assert_eq!(
            BftCluster::try_new(4, BTreeSet::new(), 0).unwrap_err(),
            BftConfigError::InvalidQuorumSize {
                quorum_size: 0,
                node_count: 4,
            }
        );
        assert_eq!(
            BftCluster::try_new(4, BTreeSet::new(), 5).unwrap_err(),
            BftConfigError::InvalidQuorumSize {
                quorum_size: 5,
                node_count: 4,
            }
        );
        assert_eq!(
            BftCluster::try_new(4, BTreeSet::from([r(4)]), 3).unwrap_err(),
            BftConfigError::ReplicaOutOfRange {
                replica: r(4),
                node_count: 4,
            }
        );

        // BftCluster::try_with_standard_quorum error variants
        assert_eq!(
            BftCluster::try_with_standard_quorum(3, BTreeSet::new()).unwrap_err(),
            BftConfigError::InvalidNodeCount {
                node_count: 3,
                min_nodes: BftCluster::MIN_NODES,
                max_nodes: SignerSet::MAX_NODES,
            }
        );
        assert_eq!(
            BftCluster::try_with_standard_quorum(SignerSet::MAX_NODES + 1, BTreeSet::new())
                .unwrap_err(),
            BftConfigError::InvalidNodeCount {
                node_count: SignerSet::MAX_NODES + 1,
                min_nodes: BftCluster::MIN_NODES,
                max_nodes: SignerSet::MAX_NODES,
            }
        );
    }
}
