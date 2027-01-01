//! محاكي إجماع بيزنطي حتمي بأسلوب **HotStuff** ذي المرحلتين (`Prepare` و `Commit`)
//! مع شهادات النصاب (`QuorumCertificate`) وكاشف الازدواجية (`EquivocationDetector`) بصفر تبعيات خارجية.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, LazyLock};

static EMPTY_PAYLOAD: LazyLock<Arc<str>> = LazyLock::new(|| Arc::from(""));

pub use crate::dst_primitives::{NodeSet as SignerSet, NodeSetError as SignerSetError};

mod replica;
mod types;

pub use replica::{BftReplica, InlineQcs, InlineQcsIntoIter, ReplicaBehavior, ViewOutcome};
pub use types::{
    BftConfigError, BftError, BlockId, EquivocationDetector, EquivocationEvidence, Phase, Proposal,
    QuorumCertificate, ReplicaId, View, Vote, bft_quorum,
};

#[derive(Debug, Clone)]
pub struct BftCluster {
    replicas: Vec<BftReplica>,
    quorum_size: usize,
    detector: EquivocationDetector,
}

impl BftCluster {
    pub const MIN_NODES: usize = 4;

    /// ينشئ عنقودًا من `node_count` عقدة بتحديد مجموعة العقد البيزنطية وحجم النصاب المطلوب
    /// مع تمرير السقوف الافتراضية الصريحة لكاشف الازدواجية.
    pub fn try_new(
        node_count: usize,
        byzantine_nodes: BTreeSet<ReplicaId>,
        quorum_size: usize,
    ) -> Result<Self, BftConfigError> {
        Self::try_new_with_detector_limits(
            node_count,
            byzantine_nodes,
            quorum_size,
            EquivocationDetector::DEFAULT_MAX_SEEN_VOTES,
            EquivocationDetector::DEFAULT_MAX_EVIDENCES,
        )
    }

    /// ينشئ عنقودًا بحدود سعة صريحة لكاشف الازدواجية (`max_seen_votes` و`max_evidences`).
    pub fn try_new_with_detector_limits(
        node_count: usize,
        byzantine_nodes: BTreeSet<ReplicaId>,
        quorum_size: usize,
        max_seen_votes: usize,
        max_evidences: usize,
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
        let detector = EquivocationDetector::try_new(max_seen_votes, max_evidences)?;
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
            detector,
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

    /// يُقلم الأصوات المتقادمة في كاشف الازدواجية قبل أفق الجولة `min_view`.
    pub fn prune_detector_before_view(&mut self, min_view: View) -> usize {
        self.detector.prune_before_view(min_view)
    }

    /// يتحقّق من ثوابت أمان BFT فعليًا عبر جميع الجولات والنسخ الصادقة وشهادات الالتزام:
    /// 1. كل شهادة في `commit_qcs` صالحة لمرحلة `Commit` وتطابق نصاب وحدود العنقود.
    /// 2. لا يوجد تعارض بين أي شهادتَي التزام في نفس الجولة، وتتقاطع كل شهادتَي التزام في نسخة صادقة واحدة على الأقل.
    /// 3. اتفاق تام (`Agreement`) عبر جميع النسخ الصادقة في كل جولة مُلتزَم بها سابقًا أو حاليًا،
    ///    وتطابق كل شهادة في `commit_qcs` مع قرارات النسخ الصادقة في تلك الجولة.
    pub fn check_safety(&self, commit_qcs: &[QuorumCertificate]) -> bool {
        let node_count = self.replicas.len();

        // 1) التحقق من صلاحية كل شهادة التزام، ومن عدم وجود كتلتين متعارضتين في نفس الجولة،
        //    ومن تقاطع كل زوج من شهادات الالتزام في نسخة صادقة واحدة على الأقل (Quorum Intersection).
        for (i, qc_a) in commit_qcs.iter().enumerate() {
            if !qc_a.matches_cluster(Phase::Commit, self.quorum_size, node_count) {
                return false;
            }
            for qc_b in &commit_qcs[(i + 1)..] {
                if qc_a.view() == qc_b.view() && qc_a.block_id() != qc_b.block_id() {
                    return false;
                }
                let has_honest_intersection = self.replicas.iter().any(|replica| {
                    let id = replica.id().get();
                    replica.behavior() == ReplicaBehavior::Honest
                        && qc_a.signers().contains(id)
                        && qc_b.signers().contains(id)
                });
                if !has_honest_intersection {
                    return false;
                }
            }
        }

        // 2) التحقق من الاتفاق عبر جميع النسخ الصادقة في جميع الجولات المسجّلة (Agreement)
        //    بدمج مكرّرات مرتّبة ثنائيًّا بصفر تخصيص كومة.
        for (i, replica_a) in self.replicas.iter().enumerate() {
            if replica_a.behavior() != ReplicaBehavior::Honest {
                continue;
            }
            for replica_b in &self.replicas[(i + 1)..] {
                if replica_b.behavior() != ReplicaBehavior::Honest {
                    continue;
                }
                if !committed_maps_agree(replica_a.committed(), replica_b.committed()) {
                    return false;
                }
            }
        }

        // 3) التأكد من عدم تعارض أي شهادة في `commit_qcs` مع ما التزمت به النسخ الصادقة في تلك الجولة.
        for qc in commit_qcs {
            for replica in &self.replicas {
                if replica.behavior() == ReplicaBehavior::Honest
                    && let Some(&committed_block) = replica.committed().get(&qc.view())
                    && committed_block != qc.block_id()
                {
                    return false;
                }
            }
        }

        true
    }

    fn record_vote(
        detector: &mut EquivocationDetector,
        signers: &mut SignerSet,
        equivocations: &mut Vec<EquivocationEvidence>,
        vote: &Vote,
    ) -> Result<(), BftError> {
        if let Some(ev) = detector.observe(vote)? {
            equivocations.push(ev);
        }
        signers.insert(vote.voter.get());
        Ok(())
    }

    /// يُشغّل جولة صادقة يقترح فيها القائد كتلة واحدة لجميع النسخ الصادقة
    /// باستخدام خانات [`InlineQcs`] المكدّسية دون تخصيص متجهات `Vec` لكل جولة.
    pub fn run_honest_view(&mut self, proposal: &Proposal) -> Result<ViewOutcome, BftError> {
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
                )?;
            }
        }

        let mut prepare_qcs = InlineQcs::new();
        let mut commit_qcs = InlineQcs::new();

        let node_count = self.replicas.len();
        if prepare_signers.len() >= self.quorum_size {
            let prepare_qc = QuorumCertificate::try_new(
                proposal.view,
                Phase::Prepare,
                proposal.block_id,
                prepare_signers,
                self.quorum_size,
                node_count,
            )?;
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
                    )?;
                }
            }
            prepare_qcs.try_push(prepare_qc);

            if commit_signers.len() >= self.quorum_size {
                let commit_qc = QuorumCertificate::try_new(
                    proposal.view,
                    Phase::Commit,
                    proposal.block_id,
                    commit_signers,
                    self.quorum_size,
                    node_count,
                )?;
                for replica in &mut self.replicas {
                    let _ = replica.observe_commit_qc(&commit_qc);
                }
                commit_qcs.try_push(commit_qc);
            }
        }

        let safety_preserved = self.check_safety(&commit_qcs);
        Ok(ViewOutcome {
            view: proposal.view,
            prepare_qcs,
            commit_qcs,
            equivocations: new_equivocations,
            safety_preserved,
        })
    }

    /// يُنفّذ تسلسلًا متعدد الجولات من المقترحات الصادقة بالترتيب (مع تمرير `justify_qc` لكل جولة).
    pub fn run_view_sequence(
        &mut self,
        proposals: &[Proposal],
    ) -> Result<Vec<ViewOutcome>, BftError> {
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
    ) -> Result<ViewOutcome, BftError> {
        let proposal_a = Proposal {
            view,
            block_id: block_a,
            payload: Arc::clone(&EMPTY_PAYLOAD),
            justify_qc: None,
        };
        let proposal_b = Proposal {
            view,
            block_id: block_b,
            payload: Arc::clone(&EMPTY_PAYLOAD),
            justify_qc: None,
        };
        self.run_equivocating_proposals(&proposal_a, &proposal_b, honest_split_a, honest_split_b)
    }

    /// المرحلة 1 (Prepare): الصادقة تصوّت لكتلة واحدة فقط؛ البيزنطية تصوّت لكلا الكتلتين.
    fn run_equivocating_prepare_phase(
        &mut self,
        proposals: [&Proposal; 2],
        honest_splits: [&[ReplicaId]; 2],
        new_equivocations: &mut Vec<EquivocationEvidence>,
    ) -> Result<InlineQcs, BftError> {
        let view = proposals[0].view;
        let mut prepare_votes = [SignerSet::new(); 2];
        let node_count = self.replicas.len();

        for (slot, (&proposal, &targets)) in proposals.iter().zip(honest_splits.iter()).enumerate()
        {
            for &id in targets {
                if let Some(replica) = self.replicas.get_mut(id.get())
                    && let Some(vote) =
                        replica.vote_prepare(view, proposal.block_id, proposal.justify_qc.as_ref())
                {
                    Self::record_vote(
                        &mut self.detector,
                        &mut prepare_votes[slot],
                        new_equivocations,
                        &vote,
                    )?;
                }
            }
        }

        for replica in &mut self.replicas {
            if replica.behavior == ReplicaBehavior::ByzantineEquivocator {
                for (slot, proposal) in proposals.iter().enumerate() {
                    if let Some(vote) =
                        replica.vote_prepare(view, proposal.block_id, proposal.justify_qc.as_ref())
                    {
                        Self::record_vote(
                            &mut self.detector,
                            &mut prepare_votes[slot],
                            new_equivocations,
                            &vote,
                        )?;
                    }
                }
            }
        }

        let mut prepare_qcs = InlineQcs::new();
        for (slot, proposal) in proposals.iter().enumerate() {
            let signers = prepare_votes[slot];
            if signers.len() >= self.quorum_size {
                prepare_qcs.try_push(QuorumCertificate::try_new(
                    view,
                    Phase::Prepare,
                    proposal.block_id,
                    signers,
                    self.quorum_size,
                    node_count,
                )?);
            }
        }
        Ok(prepare_qcs)
    }

    /// المرحلة 2 (Commit): كل مجموعة صادقة تستلم Prepare QC الخاص بها وتصوّت Commit ثم تلاحظ Commit QC.
    fn run_equivocating_commit_phase(
        &mut self,
        view: View,
        blocks: [BlockId; 2],
        honest_splits: [&[ReplicaId]; 2],
        prepare_qcs: &[QuorumCertificate],
        new_equivocations: &mut Vec<EquivocationEvidence>,
    ) -> Result<InlineQcs, BftError> {
        let node_count = self.replicas.len();
        let mut commit_votes = [SignerSet::new(); 2];

        for qc in prepare_qcs {
            let slot = usize::from(qc.block_id != blocks[0]);
            for &id in honest_splits[slot] {
                if let Some(replica) = self.replicas.get_mut(id.get())
                    && let Some(vote) = replica.vote_commit(qc)
                {
                    Self::record_vote(
                        &mut self.detector,
                        &mut commit_votes[slot],
                        new_equivocations,
                        &vote,
                    )?;
                }
            }
            for replica in &mut self.replicas {
                if replica.behavior == ReplicaBehavior::ByzantineEquivocator
                    && let Some(vote) = replica.vote_commit(qc)
                {
                    Self::record_vote(
                        &mut self.detector,
                        &mut commit_votes[slot],
                        new_equivocations,
                        &vote,
                    )?;
                }
            }
        }

        let mut commit_qcs = InlineQcs::new();
        for (slot, &block_id) in blocks.iter().enumerate() {
            let signers = commit_votes[slot];
            if signers.len() >= self.quorum_size {
                let qc = QuorumCertificate::try_new(
                    view,
                    Phase::Commit,
                    block_id,
                    signers,
                    self.quorum_size,
                    node_count,
                )?;
                for &id in honest_splits[slot] {
                    if let Some(replica) = self.replicas.get_mut(id.get()) {
                        let _ = replica.observe_commit_qc(&qc);
                    }
                }
                commit_qcs.try_push(qc);
            }
        }
        Ok(commit_qcs)
    }

    /// يُحاكي هجوم ازدواجية بمقترحَين كاملَين (مع `justify_qc` اختياري لكل فرع) في نفس الجولة.
    pub fn run_equivocating_proposals(
        &mut self,
        proposal_a: &Proposal,
        proposal_b: &Proposal,
        honest_split_a: &[ReplicaId],
        honest_split_b: &[ReplicaId],
    ) -> Result<ViewOutcome, BftError> {
        if proposal_a.view != proposal_b.view {
            return Err(BftError::MismatchedProposalViews {
                view_a: proposal_a.view,
                view_b: proposal_b.view,
            });
        }
        let view = proposal_a.view;
        let blocks = [proposal_a.block_id, proposal_b.block_id];
        if blocks[0] == blocks[1] {
            return Err(BftError::IdenticalEquivocationBlocks {
                block_id: blocks[0],
            });
        }

        let honest_splits = [honest_split_a, honest_split_b];
        let mut new_equivocations = Vec::new();
        let prepare_qcs = self.run_equivocating_prepare_phase(
            [proposal_a, proposal_b],
            honest_splits,
            &mut new_equivocations,
        )?;
        let commit_qcs = self.run_equivocating_commit_phase(
            view,
            blocks,
            honest_splits,
            &prepare_qcs,
            &mut new_equivocations,
        )?;

        let safety_preserved = self.check_safety(&commit_qcs);
        Ok(ViewOutcome {
            view,
            prepare_qcs,
            commit_qcs,
            equivocations: new_equivocations,
            safety_preserved,
        })
    }
}

/// يقارن خريطتَي التزام مرتّبتَين (`BTreeMap<View, BlockId>`) بدمج مكرّرَين خطّيًّا بصفر تخصيص كومة.
fn committed_maps_agree(a: &BTreeMap<View, BlockId>, b: &BTreeMap<View, BlockId>) -> bool {
    let mut iter_a = a.iter();
    let mut iter_b = b.iter();
    let mut next_a = iter_a.next();
    let mut next_b = iter_b.next();
    while let (Some((&view_a, &block_a)), Some((&view_b, &block_b))) = (next_a, next_b) {
        match view_a.cmp(&view_b) {
            Ordering::Less => next_a = iter_a.next(),
            Ordering::Greater => next_b = iter_b.next(),
            Ordering::Equal => {
                if block_a != block_b {
                    return false;
                }
                next_a = iter_a.next();
                next_b = iter_b.next();
            }
        }
    }
    true
}

#[cfg(test)]
#[path = "bft_dst_tests.rs"]
mod tests;
