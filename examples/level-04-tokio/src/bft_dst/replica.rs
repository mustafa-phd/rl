//! حالة النسخة البيزنطية (`BftReplica`) ونتائج الجولات (`InlineQcs`, `ViewOutcome`).

use std::collections::BTreeMap;

use super::{
    BftConfigError, BftError, BlockId, EquivocationEvidence, Phase, QuorumCertificate, ReplicaId,
    SignerSet, View, Vote,
};

/// سلوك النسخة في المحاكي: صادقة تتبع قواعد HotStuff أو بيزنطية تُرسل أصواتًا متعارضة.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplicaBehavior {
    Honest,
    ByzantineEquivocator,
}

/// حالة نسخة واحدة في محاكي HotStuff.
///
/// جميع الحقول الخاصة بثوابت البروتوكول مغلقة للتعديل المباشر وتُقرأ عبر دوال قراءة فقط.
#[derive(Debug, Clone)]
pub struct BftReplica {
    pub(super) id: ReplicaId,
    pub(super) behavior: ReplicaBehavior,
    quorum_size: usize,
    node_count: usize,
    locked_qc: Option<QuorumCertificate>,
    pub(super) voted_in: BTreeMap<(View, Phase), BlockId>,
    pub(super) committed: BTreeMap<View, BlockId>,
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

    pub const fn id(&self) -> ReplicaId {
        self.id
    }

    pub const fn behavior(&self) -> ReplicaBehavior {
        self.behavior
    }

    pub const fn locked_qc(&self) -> Option<QuorumCertificate> {
        self.locked_qc
    }

    pub fn committed(&self) -> &BTreeMap<View, BlockId> {
        &self.committed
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
                        qc.matches_cluster(Phase::Prepare, self.quorum_size, self.node_count)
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
        if !prepare_qc.matches_cluster(Phase::Prepare, self.quorum_size, self.node_count) {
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

    /// تُثبّت النسخة الالتزام بالكتلة عند استلام شهادة `Commit` صالحة ومكتملة النصاب،
    /// مع الحفاظ على ثبات أول كتلة ملتزَم بها في كل جولة ورفض أي شهادة التزام متعارضة.
    pub fn observe_commit_qc(&mut self, commit_qc: &QuorumCertificate) -> Result<bool, BftError> {
        if !commit_qc.matches_cluster(Phase::Commit, self.quorum_size, self.node_count) {
            return Ok(false);
        }
        match self.committed.get(&commit_qc.view) {
            Some(&existing_block) if existing_block == commit_qc.block_id => Ok(false),
            Some(&existing_block) => Err(BftError::ConflictingCommitQc {
                replica: self.id,
                view: commit_qc.view,
                existing_block,
                conflicting_block: commit_qc.block_id,
            }),
            None => {
                self.committed.insert(commit_qc.view, commit_qc.block_id);
                Ok(true)
            }
        }
    }
}

/// حاوية شهادات نصاب مكدّسية (`0..=2` شهادات) بلا أي تخصيص كومة ولا `unsafe`،
/// تمنع تدوير `Vec::new()` المتكرر في كل جولة محاكاة صادقة أو ازدواجية.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum InlineQcs {
    #[default]
    Empty,
    One([QuorumCertificate; 1]),
    Two([QuorumCertificate; 2]),
}

impl InlineQcs {
    pub const fn new() -> Self {
        Self::Empty
    }

    pub const fn as_slice(&self) -> &[QuorumCertificate] {
        match self {
            Self::Empty => &[],
            Self::One(items) => items.as_slice(),
            Self::Two(items) => items.as_slice(),
        }
    }

    /// يُدرج شهادة نصاب ضمن الخانتَين المكدّسيتَين ويعيد `false` إن امتلأتا.
    pub fn try_push(&mut self, qc: QuorumCertificate) -> bool {
        match *self {
            Self::Empty => {
                *self = Self::One([qc]);
                true
            }
            Self::One([first]) => {
                *self = Self::Two([first, qc]);
                true
            }
            Self::Two(_) => false,
        }
    }
}

impl std::ops::Deref for InlineQcs {
    type Target = [QuorumCertificate];

    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

impl AsRef<[QuorumCertificate]> for InlineQcs {
    fn as_ref(&self) -> &[QuorumCertificate] {
        self.as_slice()
    }
}

/// مكرّر مكدّسي على [`InlineQcs`] بصفر تخصيص كومة.
#[derive(Debug, Clone)]
pub struct InlineQcsIntoIter {
    items: InlineQcs,
    idx: usize,
}

impl Iterator for InlineQcsIntoIter {
    type Item = QuorumCertificate;

    fn next(&mut self) -> Option<Self::Item> {
        let item = self.items.as_slice().get(self.idx).copied()?;
        self.idx += 1;
        Some(item)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let rem = self.items.as_slice().len().saturating_sub(self.idx);
        (rem, Some(rem))
    }
}

impl ExactSizeIterator for InlineQcsIntoIter {}

impl IntoIterator for InlineQcs {
    type Item = QuorumCertificate;
    type IntoIter = InlineQcsIntoIter;

    fn into_iter(self) -> Self::IntoIter {
        InlineQcsIntoIter {
            items: self,
            idx: 0,
        }
    }
}

/// نتيجة تنفيذ جولة HotStuff في المحاكي الحتمي.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewOutcome {
    pub view: View,
    pub prepare_qcs: InlineQcs,
    pub commit_qcs: InlineQcs,
    pub equivocations: Vec<EquivocationEvidence>,
    pub safety_preserved: bool,
}
