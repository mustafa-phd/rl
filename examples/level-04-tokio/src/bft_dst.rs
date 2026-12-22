//! محاكي إجماع بيزنطي حتمي بأسلوب **HotStuff** ذي المرحلتين (`Prepare` و `Commit`)
//! مع شهادات النصاب (`QuorumCertificate`) وكاشف الازدواجية (`EquivocationDetector`) بصفر تبعيات خارجية.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

/// معرّف فريد لنسخة (Replica) في عنقود BFT.
pub type ReplicaId = usize;

/// رقم الجولة (View) في بروتوكول HotStuff.
pub type View = u64;

/// معرّف كتلة مقترَحة (يمثّل تجزئة الكتلة في المحاكي الحتمي).
pub type BlockId = u64;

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
    pub payload: String,
    pub justify_qc: Option<QuorumCertificate>,
}

/// صوت نسخة واحدة في مرحلة وجولة محددتَين.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vote {
    pub view: View,
    pub phase: Phase,
    pub block_id: BlockId,
    pub voter: ReplicaId,
}

/// شهادة نصاب (`QC`) تُثبت حصول كتلة في `(view, phase)` على `>= quorum` من الأصوات المتميزة.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuorumCertificate {
    pub view: View,
    pub phase: Phase,
    pub block_id: BlockId,
    pub signers: BTreeSet<ReplicaId>,
}

impl QuorumCertificate {
    /// يتحقّق من تطابق المرحلة، وصلاحية جميع الموقّعين كأعضاء في العنقود (`signer < node_count`)،
    /// واكتمال نصاب الموقّعين المتميزين (`BTreeSet` يمنع التكرار تلقائيًا).
    ///
    /// ملاحظة: يتعمّد هذا المحاكي إغفال التحقق التشفيري من التواقيع (مثل BLS/Ed25519)
    /// ويركّز على ثوابت النصاب وقواعد البروتوكول الحتمية.
    pub fn is_valid(&self, expected_phase: Phase, quorum_size: usize, node_count: usize) -> bool {
        quorum_size > 0
            && self.phase == expected_phase
            && self.signers.len() >= quorum_size
            && self.signers.iter().all(|&signer| signer < node_count)
    }
}

/// دليل تشفيري/منطقي على ازدواجية التصويت (Equivocation): نفس النسخة صوّتت لكتلتين مختلفتين
/// في نفس `(view, phase)`.
#[derive(Debug, Clone, PartialEq, Eq)]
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
                self.evidences.push(evidence.clone());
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
    pub fn new(
        id: ReplicaId,
        behavior: ReplicaBehavior,
        quorum_size: usize,
        node_count: usize,
    ) -> Self {
        assert!(node_count >= 1, "node_count must be at least 1");
        assert!(id < node_count, "replica id must be < node_count");
        assert!(
            quorum_size > 0 && quorum_size <= node_count,
            "quorum_size must be within 1..=node_count"
        );
        Self {
            id,
            behavior,
            quorum_size,
            node_count,
            locked_qc: None,
            voted_in: BTreeMap::new(),
            committed: BTreeMap::new(),
        }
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
            if let Some(qc) = justify_qc {
                if qc.block_id != block_id {
                    return None;
                }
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
            if let Some(ref current_lock) = self.locked_qc {
                if prepare_qc.view < current_lock.view
                    || (prepare_qc.view == current_lock.view
                        && prepare_qc.block_id != current_lock.block_id)
                {
                    return None;
                }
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
                self.locked_qc = Some(prepare_qc.clone());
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
    replicas: BTreeMap<ReplicaId, BftReplica>,
    quorum_size: usize,
    detector: EquivocationDetector,
}

impl BftCluster {
    /// ينشئ عنقودًا من `node_count` عقدة بتحديد مجموعة العقد البيزنطية وحجم النصاب المطلوب.
    pub fn new(
        node_count: usize,
        byzantine_nodes: BTreeSet<ReplicaId>,
        quorum_size: usize,
    ) -> Self {
        assert!(node_count >= 4, "BFT cluster requires at least 4 replicas");
        assert!(
            quorum_size > 0 && quorum_size <= node_count,
            "quorum_size must be within 1..=node_count"
        );
        let mut replicas = BTreeMap::new();
        for id in 0..node_count {
            let behavior = if byzantine_nodes.contains(&id) {
                ReplicaBehavior::ByzantineEquivocator
            } else {
                ReplicaBehavior::Honest
            };
            replicas.insert(id, BftReplica::new(id, behavior, quorum_size, node_count));
        }
        Self {
            replicas,
            quorum_size,
            detector: EquivocationDetector::new(),
        }
    }

    /// ينشئ عنقودًا بالنصاب القياسي `n - (n - 1) / 3`.
    pub fn with_standard_quorum(node_count: usize, byzantine_nodes: BTreeSet<ReplicaId>) -> Self {
        let (quorum_size, _) = bft_quorum(node_count).expect("node_count >= 4");
        Self::new(node_count, byzantine_nodes, quorum_size)
    }

    pub fn quorum_size(&self) -> usize {
        self.quorum_size
    }

    pub fn replicas(&self) -> &BTreeMap<ReplicaId, BftReplica> {
        &self.replicas
    }

    pub fn detector(&self) -> &EquivocationDetector {
        &self.detector
    }

    /// يُشغّل جولة صادقة يقترح فيها القائد كتلة واحدة لجميع النسخ الصادقة.
    pub fn run_honest_view(&mut self, proposal: &Proposal) -> ViewOutcome {
        let mut prepare_signers = BTreeSet::new();
        let mut new_equivocations = Vec::new();

        for replica in self.replicas.values_mut() {
            if replica.behavior == ReplicaBehavior::Honest {
                if let Some(vote) = replica.vote_prepare(
                    proposal.view,
                    proposal.block_id,
                    proposal.justify_qc.as_ref(),
                ) {
                    if let Some(ev) = self.detector.observe(&vote) {
                        new_equivocations.push(ev);
                    }
                    prepare_signers.insert(vote.voter);
                }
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
            let mut commit_signers = BTreeSet::new();
            for replica in self.replicas.values_mut() {
                if replica.behavior == ReplicaBehavior::Honest {
                    if let Some(vote) = replica.vote_commit(&prepare_qc) {
                        if let Some(ev) = self.detector.observe(&vote) {
                            new_equivocations.push(ev);
                        }
                        commit_signers.insert(vote.voter);
                    }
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
                for replica in self.replicas.values_mut() {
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
        let proposal_a = Proposal {
            view,
            block_id: block_a,
            payload: String::new(),
            justify_qc: None,
        };
        let proposal_b = Proposal {
            view,
            block_id: block_b,
            payload: String::new(),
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
        let block_a = proposal_a.block_id;
        let block_b = proposal_b.block_id;
        assert_ne!(
            block_a, block_b,
            "equivocation requires two distinct blocks"
        );

        let mut prepare_votes: BTreeMap<BlockId, BTreeSet<ReplicaId>> = BTreeMap::new();
        let mut new_equivocations = Vec::new();

        // المرحلة 1 (Prepare): الصادقة تصوّت لكتلة واحدة فقط؛ البيزنطية تصوّت لكلا الكتلتين
        for &id in honest_split_a {
            if let Some(replica) = self.replicas.get_mut(&id) {
                if let Some(vote) =
                    replica.vote_prepare(view, block_a, proposal_a.justify_qc.as_ref())
                {
                    if let Some(ev) = self.detector.observe(&vote) {
                        new_equivocations.push(ev);
                    }
                    prepare_votes.entry(block_a).or_default().insert(vote.voter);
                }
            }
        }
        for &id in honest_split_b {
            if let Some(replica) = self.replicas.get_mut(&id) {
                if let Some(vote) =
                    replica.vote_prepare(view, block_b, proposal_b.justify_qc.as_ref())
                {
                    if let Some(ev) = self.detector.observe(&vote) {
                        new_equivocations.push(ev);
                    }
                    prepare_votes.entry(block_b).or_default().insert(vote.voter);
                }
            }
        }

        let byzantine_ids: Vec<ReplicaId> = self
            .replicas
            .values()
            .filter(|r| r.behavior == ReplicaBehavior::ByzantineEquivocator)
            .map(|r| r.id)
            .collect();

        for &id in &byzantine_ids {
            if let Some(replica) = self.replicas.get_mut(&id) {
                for proposal in [proposal_a, proposal_b] {
                    if let Some(vote) =
                        replica.vote_prepare(view, proposal.block_id, proposal.justify_qc.as_ref())
                    {
                        if let Some(ev) = self.detector.observe(&vote) {
                            new_equivocations.push(ev);
                        }
                        prepare_votes
                            .entry(proposal.block_id)
                            .or_default()
                            .insert(vote.voter);
                    }
                }
            }
        }

        let mut prepare_qcs = Vec::new();
        for &block_id in &[block_a, block_b] {
            if let Some(signers) = prepare_votes.get(&block_id) {
                if signers.len() >= self.quorum_size {
                    prepare_qcs.push(QuorumCertificate {
                        view,
                        phase: Phase::Prepare,
                        block_id,
                        signers: signers.clone(),
                    });
                }
            }
        }

        // المرحلة 2 (Commit): كل مجموعة صادقة تستلم Prepare QC الخاص بها وتصوّت Commit
        let mut commit_votes: BTreeMap<BlockId, BTreeSet<ReplicaId>> = BTreeMap::new();
        for qc in &prepare_qcs {
            let targets = if qc.block_id == block_a {
                honest_split_a
            } else {
                honest_split_b
            };
            for &id in targets {
                if let Some(replica) = self.replicas.get_mut(&id) {
                    if let Some(vote) = replica.vote_commit(qc) {
                        if let Some(ev) = self.detector.observe(&vote) {
                            new_equivocations.push(ev);
                        }
                        commit_votes
                            .entry(qc.block_id)
                            .or_default()
                            .insert(vote.voter);
                    }
                }
            }
            for &id in &byzantine_ids {
                if let Some(replica) = self.replicas.get_mut(&id) {
                    if let Some(vote) = replica.vote_commit(qc) {
                        if let Some(ev) = self.detector.observe(&vote) {
                            new_equivocations.push(ev);
                        }
                        commit_votes
                            .entry(qc.block_id)
                            .or_default()
                            .insert(vote.voter);
                    }
                }
            }
        }

        let mut commit_qcs = Vec::new();
        for &block_id in &[block_a, block_b] {
            if let Some(signers) = commit_votes.get(&block_id) {
                if signers.len() >= self.quorum_size {
                    let qc = QuorumCertificate {
                        view,
                        phase: Phase::Commit,
                        block_id,
                        signers: signers.clone(),
                    };
                    let targets = if block_id == block_a {
                        honest_split_a
                    } else {
                        honest_split_b
                    };
                    for &id in targets {
                        if let Some(replica) = self.replicas.get_mut(&id) {
                            replica.observe_commit_qc(&qc);
                        }
                    }
                    commit_qcs.push(qc);
                }
            }
        }

        let committed_blocks: BTreeSet<BlockId> = commit_qcs.iter().map(|qc| qc.block_id).collect();
        ViewOutcome {
            view,
            prepare_qcs,
            commit_qcs,
            equivocations: new_equivocations,
            safety_preserved: committed_blocks.len() <= 1,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let mut cluster = BftCluster::with_standard_quorum(4, BTreeSet::from([3]));
        let proposal = Proposal {
            view: 1,
            block_id: 101,
            payload: "tx:mint:100".to_string(),
            justify_qc: None,
        };

        let outcome = cluster.run_honest_view(&proposal);
        assert!(outcome.safety_preserved);
        assert_eq!(outcome.prepare_qcs.len(), 1);
        assert_eq!(outcome.commit_qcs.len(), 1);
        assert_eq!(outcome.commit_qcs[0].block_id, 101);
        assert!(outcome.equivocations.is_empty());

        for id in 0..3 {
            assert_eq!(cluster.replicas()[&id].committed.get(&1), Some(&101));
        }
    }

    #[test]
    fn safety_holds_under_byzantine_equivocation_when_f_less_than_n_div_3() {
        // n = 4, f = 1 (< 4 / 3), quorum = 3: يستحيل تشكيل شهادتَي التزام متعارضتين
        let mut c4 = BftCluster::with_standard_quorum(4, BTreeSet::from([3]));
        let out4 = c4.run_equivocating_view(1, 0xAA, 0xBB, &[0, 1], &[2]);
        assert!(
            out4.safety_preserved,
            "BFT safety must hold for n=4 with f=1 < n/3"
        );
        assert!(
            out4.commit_qcs.len() <= 1,
            "at most one block may commit in a view when f < n/3"
        );
        assert_eq!(out4.commit_qcs[0].block_id, 0xAA);
        assert!(c4.detector().flagged_byzantine().contains(&3));

        // n = 7, f = 2 (< 7 / 3), quorum = 5: تقاطع أي نصابين يحتوي على عقدة صادقة واحدة على الأقل
        let mut c7 = BftCluster::with_standard_quorum(7, BTreeSet::from([5, 6]));
        let out7 = c7.run_equivocating_view(1, 0x11, 0x22, &[0, 1, 2], &[3, 4]);
        assert!(
            out7.safety_preserved,
            "BFT safety must hold for n=7 with f=2 < n/3"
        );
        assert_eq!(out7.commit_qcs.len(), 1);
        assert_eq!(out7.commit_qcs[0].block_id, 0x11);
        assert_eq!(c7.detector().flagged_byzantine(), &BTreeSet::from([5, 6]));
    }

    #[test]
    fn safety_violated_when_byzantine_faults_reach_n_div_3() {
        // n = 4 مع f = 2 عقد بيزنطية (>= n/3) ونصاب 3: تشهد النسختان البيزنطيتان للكتلتين معًا
        // فتحصل block_a على {0, 2, 3} و block_b على {1, 2, 3} -> التزام متعارض (Split-Brain)!
        let mut c4 = BftCluster::with_standard_quorum(4, BTreeSet::from([2, 3]));
        let out4 = c4.run_equivocating_view(1, 0xAA, 0xBB, &[0], &[1]);
        assert!(
            !out4.safety_preserved,
            "BFT safety MUST break when f=2 >= n/3 for n=4"
        );
        assert_eq!(out4.prepare_qcs.len(), 2);
        assert_eq!(out4.commit_qcs.len(), 2);
        assert_eq!(c4.replicas()[&0].committed.get(&1), Some(&0xAA));
        assert_eq!(c4.replicas()[&1].committed.get(&1), Some(&0xBB));
        assert_eq!(c4.detector().flagged_byzantine(), &BTreeSet::from([2, 3]));

        // n = 6 مع f = 2 (>= 6 / 3) ونصاب n - 2 = 4: {0, 1, 4, 5} ضد {2, 3, 4, 5}
        let mut c6 = BftCluster::new(6, BTreeSet::from([4, 5]), 4);
        let out6 = c6.run_equivocating_view(2, 0x10, 0x20, &[0, 1], &[2, 3]);
        assert!(
            !out6.safety_preserved,
            "BFT safety MUST break when f=2 >= n/3 for n=6 with quorum=4"
        );
        assert_eq!(out6.commit_qcs.len(), 2);
    }

    #[test]
    fn equivocation_detection_is_deterministic() {
        let run = || {
            let mut cluster = BftCluster::with_standard_quorum(4, BTreeSet::from([3]));
            cluster.run_equivocating_view(5, 1000, 2000, &[0, 1], &[2])
        };
        let a = run();
        let b = run();
        assert_eq!(a, b);
        assert!(!a.equivocations.is_empty());
        assert_eq!(a.equivocations[0].replica, 3);
        assert_eq!(a.equivocations[0].first_block, 1000);
        assert_eq!(a.equivocations[0].second_block, 2000);
    }

    #[test]
    fn cross_view_lock_rejects_conflicting_proposal_without_higher_justify_qc() {
        let mut cluster = BftCluster::with_standard_quorum(4, BTreeSet::from([3]));
        let v1_proposal = Proposal {
            view: 1,
            block_id: 0xAA,
            payload: "tx:lock:a".to_string(),
            justify_qc: None,
        };

        let out_v1 = cluster.run_honest_view(&v1_proposal);
        assert_eq!(out_v1.commit_qcs.len(), 1);
        let lock_qc_v1 = out_v1.prepare_qcs[0].clone();
        for id in 0..3 {
            assert_eq!(cluster.replicas()[&id].locked_qc, Some(lock_qc_v1.clone()));
        }

        // مقترح متعارض في جولة أعلى بدون justify_qc يُرفض من جميع النسخ الصادقة المقفولة
        let v2_no_justify = Proposal {
            view: 2,
            block_id: 0xBB,
            payload: "tx:conflict:b".to_string(),
            justify_qc: None,
        };
        let out_v2_none = cluster.run_honest_view(&v2_no_justify);
        assert!(out_v2_none.prepare_qcs.is_empty());
        assert!(out_v2_none.commit_qcs.is_empty());

        // justify_qc قديمة بنفس جولة القفل (view == lock.view) لا تكسر القفل
        let v2_stale_justify = Proposal {
            view: 2,
            block_id: 0xBB,
            payload: "tx:conflict:b".to_string(),
            justify_qc: Some(lock_qc_v1.clone()),
        };
        let out_v2_stale = cluster.run_honest_view(&v2_stale_justify);
        assert!(out_v2_stale.prepare_qcs.is_empty());
        assert!(out_v2_stale.commit_qcs.is_empty());

        // justify_qc ناقصة النصاب أو من مرحلة Commit لا تكسر القفل في جولة 3
        let under_quorum_qc = QuorumCertificate {
            view: 2,
            phase: Phase::Prepare,
            block_id: 0xBB,
            signers: BTreeSet::from([0, 1]),
        };
        let wrong_phase_qc = QuorumCertificate {
            view: 2,
            phase: Phase::Commit,
            block_id: 0xBB,
            signers: BTreeSet::from([0, 1, 2]),
        };
        let rejected = cluster.run_view_sequence(&[
            Proposal {
                view: 3,
                block_id: 0xBB,
                payload: "under-quorum".to_string(),
                justify_qc: Some(under_quorum_qc),
            },
            Proposal {
                view: 3,
                block_id: 0xBB,
                payload: "wrong-phase".to_string(),
                justify_qc: Some(wrong_phase_qc),
            },
            // جولة أقدم من locked_qc.view تُرفض حتى لنفس الكتلة
            Proposal {
                view: 0,
                block_id: 0xAA,
                payload: "stale-view".to_string(),
                justify_qc: None,
            },
        ]);
        for out in rejected {
            assert!(out.prepare_qcs.is_empty());
            assert!(out.commit_qcs.is_empty());
        }

        // حتى مع ازدواجية القائد البيزنطي في جولة 2، ترفض النسخ الصادقة المقفولة الكتلتين المتعارضتين
        let out_equiv = cluster.run_equivocating_view(2, 0xBB, 0xCC, &[0, 1], &[2]);
        assert!(out_equiv.safety_preserved);
        assert!(out_equiv.prepare_qcs.is_empty());
        assert!(out_equiv.commit_qcs.is_empty());
    }

    #[test]
    fn higher_view_prepare_justify_qc_unlocks_conflicting_proposal() {
        let mut cluster = BftCluster::with_standard_quorum(4, BTreeSet::from([3]));

        // جولة 1: تقفل النسخ الصادقة على الكتلة 0xAA عند view = 1
        let out_v1 = cluster.run_honest_view(&Proposal {
            view: 1,
            block_id: 0xAA,
            payload: "tx:v1:a".to_string(),
            justify_qc: None,
        });
        assert_eq!(out_v1.commit_qcs.len(), 1);
        assert_eq!(cluster.replicas()[&0].locked_qc.as_ref().unwrap().view, 1);

        // جولة 3: شهادة Prepare QC صالحة من جولة 2 (> locked_qc.view = 1) بنصاب 3 تفكّ القفل وفق safeNode
        let higher_prepare_qc = QuorumCertificate {
            view: 2,
            phase: Phase::Prepare,
            block_id: 0xBB,
            signers: BTreeSet::from([1, 2, 3]),
        };
        let out_v3 = cluster.run_honest_view(&Proposal {
            view: 3,
            block_id: 0xBB,
            payload: "tx:v3:b".to_string(),
            justify_qc: Some(higher_prepare_qc),
        });
        assert!(out_v3.safety_preserved);
        assert_eq!(out_v3.prepare_qcs.len(), 1);
        assert_eq!(out_v3.commit_qcs.len(), 1);
        assert_eq!(out_v3.commit_qcs[0].block_id, 0xBB);

        for id in 0..3 {
            let replica = &cluster.replicas()[&id];
            assert_eq!(replica.committed.get(&3), Some(&0xBB));
            let lock = replica
                .locked_qc
                .as_ref()
                .expect("replica must stay locked");
            assert_eq!(lock.view, 3);
            assert_eq!(lock.block_id, 0xBB);
        }
    }

    #[test]
    fn vote_commit_enforces_quorum_and_monotonic_locked_qc() {
        let mut replica = BftReplica::new(0, ReplicaBehavior::Honest, 3, 4);

        // شهادة Prepare ناقصة النصاب تُرفض ولا تُقفل النسخة
        let under_quorum_qc = QuorumCertificate {
            view: 2,
            phase: Phase::Prepare,
            block_id: 0x10,
            signers: BTreeSet::from([0, 1]),
        };
        assert_eq!(replica.vote_commit(&under_quorum_qc), None);
        assert_eq!(replica.locked_qc, None);

        // شهادة من مرحلة Commit تُرفض في vote_commit
        let commit_phase_qc = QuorumCertificate {
            view: 2,
            phase: Phase::Commit,
            block_id: 0x10,
            signers: BTreeSet::from([0, 1, 2]),
        };
        assert_eq!(replica.vote_commit(&commit_phase_qc), None);
        assert_eq!(replica.locked_qc, None);

        // شهادة Prepare صالحة في الجولة 3 تُقفل النسخة عند view = 3
        let qc_v3 = QuorumCertificate {
            view: 3,
            phase: Phase::Prepare,
            block_id: 0x33,
            signers: BTreeSet::from([0, 1, 2]),
        };
        let vote_v3 = replica.vote_commit(&qc_v3).expect("valid v3 prepare QC");
        assert_eq!(vote_v3.view, 3);
        assert_eq!(vote_v3.phase, Phase::Commit);
        assert_eq!(replica.locked_qc, Some(qc_v3.clone()));

        // شهادة Prepare صالحة من جولة أقدم (view = 1) تُرفض قبل تعديل voted_in أو locked_qc
        let older_qc_v1 = QuorumCertificate {
            view: 1,
            phase: Phase::Prepare,
            block_id: 0x11,
            signers: BTreeSet::from([0, 1, 2]),
        };
        assert_eq!(replica.vote_commit(&older_qc_v1), None);
        assert!(
            !replica.voted_in.contains_key(&(1, Phase::Commit)),
            "stale prepare_qc must not record a Commit vote in voted_in"
        );
        assert_eq!(
            replica.locked_qc,
            Some(qc_v3.clone()),
            "locked_qc must never downgrade to an older view"
        );

        // شهادة Prepare لكتلة مخالفة في نفس جولة القفل (view = 3) تُرفض أيضًا
        let conflicting_same_view_qc = QuorumCertificate {
            view: 3,
            phase: Phase::Prepare,
            block_id: 0x99,
            signers: BTreeSet::from([0, 1, 2]),
        };
        assert_eq!(replica.vote_commit(&conflicting_same_view_qc), None);
        assert_eq!(replica.locked_qc, Some(qc_v3));

        // شهادة Prepare صالحة في جولة أعلى (view = 4) تُقدّم locked_qc رتيبًا
        let qc_v4 = QuorumCertificate {
            view: 4,
            phase: Phase::Prepare,
            block_id: 0x44,
            signers: BTreeSet::from([0, 1, 2]),
        };
        assert!(replica.vote_commit(&qc_v4).is_some());
        assert_eq!(replica.locked_qc, Some(qc_v4));
    }

    #[test]
    fn safe_node_rejects_proposal_whose_block_does_not_match_justify_qc() {
        let mut cluster = BftCluster::with_standard_quorum(4, BTreeSet::from([3]));

        // جولة 1: تقفل النسخ الصادقة على الكتلة 0xAA عند view = 1
        let out_v1 = cluster.run_honest_view(&Proposal {
            view: 1,
            block_id: 0xAA,
            payload: "tx:v1:a".to_string(),
            justify_qc: None,
        });
        assert_eq!(out_v1.commit_qcs.len(), 1);
        let lock_qc_v1 = out_v1.prepare_qcs[0].clone();

        // هجوم خصومي: شهادة تبرير صالحة من جولة 2 للكتلة 0xCC بينما المقترح يطلب التصويت للكتلة 0xBB
        let mismatched_justify_qc = QuorumCertificate {
            view: 2,
            phase: Phase::Prepare,
            block_id: 0xCC,
            signers: BTreeSet::from([1, 2, 3]),
        };
        let adversarial_proposal = Proposal {
            view: 3,
            block_id: 0xBB,
            payload: "tx:adversarial:mismatched".to_string(),
            justify_qc: Some(mismatched_justify_qc.clone()),
        };

        let out_v3 = cluster.run_honest_view(&adversarial_proposal);
        assert!(
            out_v3.prepare_qcs.is_empty(),
            "replicas must reject a proposal whose block_id differs from justify_qc.block_id"
        );
        assert!(out_v3.commit_qcs.is_empty());

        for id in 0..3 {
            let replica = &cluster.replicas()[&id];
            assert_eq!(replica.locked_qc, Some(lock_qc_v1.clone()));
            assert_eq!(replica.committed.get(&3), None);
        }

        // التحقق المباشر على نسخة منفردة أيضًا
        let mut replica = BftReplica::new(0, ReplicaBehavior::Honest, 3, 4);
        assert!(replica.vote_commit(&lock_qc_v1).is_some());
        assert_eq!(
            replica.vote_prepare(3, 0xBB, Some(&mismatched_justify_qc)),
            None
        );
    }

    #[test]
    fn quorum_certificate_rejects_out_of_range_signers() {
        let forged_qc = QuorumCertificate {
            view: 2,
            phase: Phase::Prepare,
            block_id: 0xBB,
            signers: BTreeSet::from([0, 1, 99]),
        };
        assert!(!forged_qc.is_valid(Phase::Prepare, 3, 4));

        let valid_qc = QuorumCertificate {
            view: 2,
            phase: Phase::Prepare,
            block_id: 0xBB,
            signers: BTreeSet::from([0, 1, 3]),
        };
        assert!(valid_qc.is_valid(Phase::Prepare, 3, 4));

        let mut replica = BftReplica::new(0, ReplicaBehavior::Honest, 3, 4);
        assert_eq!(replica.vote_commit(&forged_qc), None);
        assert_eq!(replica.locked_qc, None);

        let forged_commit_qc = QuorumCertificate {
            view: 2,
            phase: Phase::Commit,
            block_id: 0xBB,
            signers: BTreeSet::from([0, 1, 4]),
        };
        replica.observe_commit_qc(&forged_commit_qc);
        assert!(replica.committed.is_empty());
    }

    #[test]
    fn delayed_older_view_prepare_qc_cannot_form_commit_quorum_after_higher_lock() {
        let mut cluster = BftCluster::with_standard_quorum(4, BTreeSet::from([3]));

        // شهادة Prepare صالحة من الجولة 1 تأخرت في الشبكة قبل وصولها لمرحلة Commit
        let delayed_prepare_qc_v1 = QuorumCertificate {
            view: 1,
            phase: Phase::Prepare,
            block_id: 0x11,
            signers: BTreeSet::from([0, 1, 3]),
        };
        assert!(delayed_prepare_qc_v1.is_valid(Phase::Prepare, cluster.quorum_size(), 4));

        // في الأثناء تقدّمت الجولة 2 وأقفلت جميع النسخ الصادقة على الكتلة 0x22
        let out_v2 = cluster.run_honest_view(&Proposal {
            view: 2,
            block_id: 0x22,
            payload: "tx:v2:locked".to_string(),
            justify_qc: None,
        });
        assert_eq!(out_v2.commit_qcs.len(), 1);
        let lock_qc_v2 = out_v2.prepare_qcs[0].clone();

        // وصول شهادة Prepare المتأخرة من الجولة 1 بعد الإقفال على الجولة 2
        let mut commit_signers_v1 = BTreeSet::new();
        for (&id, replica) in &mut cluster.replicas {
            let vote = replica.vote_commit(&delayed_prepare_qc_v1);
            if replica.behavior == ReplicaBehavior::Honest {
                assert_eq!(
                    vote, None,
                    "honest replica {id} locked on view 2 must refuse Commit vote for stale view 1"
                );
                assert!(
                    !replica.voted_in.contains_key(&(1, Phase::Commit)),
                    "honest replica {id} must not record a stale Commit vote"
                );
                assert_eq!(replica.locked_qc, Some(lock_qc_v2.clone()));
            }
            if let Some(v) = vote {
                commit_signers_v1.insert(v.voter);
            }
        }

        assert!(
            commit_signers_v1.len() < cluster.quorum_size(),
            "delayed view-1 Prepare QC must not reach Commit quorum after view-2 locks (got {} signers)",
            commit_signers_v1.len()
        );
        for id in 0..3 {
            let replica = &cluster.replicas()[&id];
            assert_eq!(replica.committed.get(&1), None);
            assert_eq!(replica.committed.get(&2), Some(&0x22));
        }
    }
}
