//! محاكي إجماع بيزنطي حتمي بأسلوب **HotStuff** ذي المرحلتين (`Prepare` و `Commit`)
//! مع شهادات النصاب (`QuorumCertificate`) وكاشف الازدواجية (`EquivocationDetector`) بصفر تبعيات خارجية.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::{Arc, LazyLock};

static EMPTY_PAYLOAD: LazyLock<Arc<str>> = LazyLock::new(|| Arc::from(""));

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

/// أخطاء تهيئة وبناء شهادات النصاب وتشغيل جولات الازدواجية في محاكي BFT الحتمي.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum BftError {
    #[error(transparent)]
    Config(#[from] BftConfigError),
    #[error("quorum certificate has {actual} signers, fewer than required quorum {required}")]
    InsufficientQuorum { actual: usize, required: usize },
    #[error("quorum certificate contains a signer outside 0..{node_count}")]
    SignerOutOfRange { node_count: usize },
    #[error("equivocating proposals target different views: {view_a} vs {view_b}")]
    MismatchedProposalViews { view_a: View, view_b: View },
    #[error("equivocation requires two distinct blocks, got identical block {block_id}")]
    IdenticalEquivocationBlocks { block_id: BlockId },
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
///
/// جميع الحقول خاصة لمنع تزوير شهادة ناقصة النصاب أو خارجة عن نطاق العنقود بعد الإنشاء؛
/// لا تُبنى أي شهادة إلا عبر [`QuorumCertificate::try_new`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuorumCertificate {
    view: View,
    phase: Phase,
    block_id: BlockId,
    signers: SignerSet,
}

impl QuorumCertificate {
    /// ينشئ شهادة نصاب مُتحقَّقًا منها تضمن صحة `node_count` و`quorum_size` واكتمال النصاب
    /// وانتماء جميع الموقّعين إلى `0..node_count`.
    ///
    /// ملاحظة: يتعمّد هذا المحاكي إغفال التحقق التشفيري من التواقيع (مثل BLS/Ed25519)
    /// ويركّز على ثوابت النصاب وقواعد البروتوكول الحتمية.
    pub fn try_new(
        view: View,
        phase: Phase,
        block_id: BlockId,
        signers: SignerSet,
        quorum_size: usize,
        node_count: usize,
    ) -> Result<Self, BftError> {
        if !(1..=SignerSet::MAX_NODES).contains(&node_count) {
            return Err(BftError::Config(BftConfigError::InvalidNodeCount {
                node_count,
                min_nodes: 1,
                max_nodes: SignerSet::MAX_NODES,
            }));
        }
        if quorum_size == 0 || quorum_size > node_count {
            return Err(BftError::Config(BftConfigError::InvalidQuorumSize {
                quorum_size,
                node_count,
            }));
        }
        if signers.len() < quorum_size {
            return Err(BftError::InsufficientQuorum {
                actual: signers.len(),
                required: quorum_size,
            });
        }
        if !signers.all_within(node_count) {
            return Err(BftError::SignerOutOfRange { node_count });
        }
        Ok(Self {
            view,
            phase,
            block_id,
            signers,
        })
    }

    pub const fn view(&self) -> View {
        self.view
    }

    pub const fn phase(&self) -> Phase {
        self.phase
    }

    pub const fn block_id(&self) -> BlockId {
        self.block_id
    }

    pub const fn signers(&self) -> SignerSet {
        self.signers
    }

    /// يتحقّق من توافق الشهادة مع مرحلة ونصاب وحجم عنقود معيَّن (لمنع تمرير شهادة بُنيت لعنقود مختلف).
    pub fn matches_cluster(
        &self,
        expected_phase: Phase,
        quorum_size: usize,
        node_count: usize,
    ) -> bool {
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
///
/// جميع الحقول الخاصة بثوابت البروتوكول مغلقة للتعديل المباشر وتُقرأ عبر دوال قراءة فقط.
#[derive(Debug, Clone)]
pub struct BftReplica {
    id: ReplicaId,
    behavior: ReplicaBehavior,
    quorum_size: usize,
    node_count: usize,
    locked_qc: Option<QuorumCertificate>,
    voted_in: BTreeMap<(View, Phase), BlockId>,
    committed: BTreeMap<View, BlockId>,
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

    /// تُثبّت النسخة الالتزام بالكتلة عند استلام شهادة `Commit` صالحة ومكتملة النصاب.
    pub fn observe_commit_qc(&mut self, commit_qc: &QuorumCertificate) {
        if commit_qc.matches_cluster(Phase::Commit, self.quorum_size, self.node_count) {
            self.committed.insert(commit_qc.view, commit_qc.block_id);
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
    ) {
        if let Some(ev) = detector.observe(vote) {
            equivocations.push(ev);
        }
        signers.insert(vote.voter.get());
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
                );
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
                    );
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
                    replica.observe_commit_qc(&commit_qc);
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
                    );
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
                        );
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
                        new_equivocations,
                        &vote,
                    );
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
                        replica.observe_commit_qc(&qc);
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
