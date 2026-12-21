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

/// مقترح كتلة من قائد الجولة.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proposal {
    pub view: View,
    pub block_id: BlockId,
    pub payload: String,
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
    pub locked_qc: Option<QuorumCertificate>,
    voted_in: BTreeMap<(View, Phase), BlockId>,
    pub committed: BTreeMap<View, BlockId>,
}

impl BftReplica {
    pub fn new(id: ReplicaId, behavior: ReplicaBehavior) -> Self {
        Self {
            id,
            behavior,
            locked_qc: None,
            voted_in: BTreeMap::new(),
            committed: BTreeMap::new(),
        }
    }

    /// تصوّت النسخة الصادقة لكتلة واحدة على الأكثر في كل `(view, phase)` مع احترام قفل `locked_qc`.
    pub fn vote_prepare(&mut self, view: View, block_id: BlockId) -> Option<Vote> {
        if self.behavior == ReplicaBehavior::Honest {
            if let Some(ref lock) = self.locked_qc {
                if lock.view == view && lock.block_id != block_id {
                    return None;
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

    /// تُقفل النسخة على شهادة `Prepare` وتُصدر صوت `Commit` لكتلة واحدة فقط في الجولة.
    pub fn vote_commit(&mut self, prepare_qc: &QuorumCertificate) -> Option<Vote> {
        if prepare_qc.phase != Phase::Prepare {
            return None;
        }
        if self.behavior == ReplicaBehavior::Honest {
            let key = (prepare_qc.view, Phase::Commit);
            if let Some(&existing) = self.voted_in.get(&key) {
                if existing != prepare_qc.block_id {
                    return None;
                }
            } else {
                self.voted_in.insert(key, prepare_qc.block_id);
            }
            self.locked_qc = Some(prepare_qc.clone());
        }
        Some(Vote {
            view: prepare_qc.view,
            phase: Phase::Commit,
            block_id: prepare_qc.block_id,
            voter: self.id,
        })
    }

    /// تُثبّت النسخة الالتزام بالكتلة عند استلام شهادة `Commit` صالحة.
    pub fn observe_commit_qc(&mut self, commit_qc: &QuorumCertificate) {
        if commit_qc.phase == Phase::Commit {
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
            replicas.insert(id, BftReplica::new(id, behavior));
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
                if let Some(vote) = replica.vote_prepare(proposal.view, proposal.block_id) {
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
        assert_ne!(
            block_a, block_b,
            "equivocation requires two distinct blocks"
        );

        let mut prepare_votes: BTreeMap<BlockId, BTreeSet<ReplicaId>> = BTreeMap::new();
        let mut new_equivocations = Vec::new();

        // المرحلة 1 (Prepare): الصادقة تصوّت لكتلة واحدة فقط؛ البيزنطية تصوّت لكلا الكتلتين
        for &id in honest_split_a {
            if let Some(replica) = self.replicas.get_mut(&id) {
                if let Some(vote) = replica.vote_prepare(view, block_a) {
                    if let Some(ev) = self.detector.observe(&vote) {
                        new_equivocations.push(ev);
                    }
                    prepare_votes.entry(block_a).or_default().insert(vote.voter);
                }
            }
        }
        for &id in honest_split_b {
            if let Some(replica) = self.replicas.get_mut(&id) {
                if let Some(vote) = replica.vote_prepare(view, block_b) {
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
                for &block_id in &[block_a, block_b] {
                    if let Some(vote) = replica.vote_prepare(view, block_id) {
                        if let Some(ev) = self.detector.observe(&vote) {
                            new_equivocations.push(ev);
                        }
                        prepare_votes
                            .entry(block_id)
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
}
