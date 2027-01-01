//! الأنواع الأساسية وشهادات النصاب (`QuorumCertificate`) وكاشف الازدواجية لـ `bft_dst`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

use super::{SignerSet, SignerSetError};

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
#[non_exhaustive]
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
    #[error("detector limit `{field}` must be at least 1, got 0")]
    InvalidDetectorLimit { field: &'static str },
}

/// أخطاء تهيئة وبناء شهادات النصاب وتشغيل جولات الازدواجية في محاكي BFT الحتمي.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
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
    #[error(
        "replica {replica} already committed block {existing_block} in view {view}, rejecting conflicting commit block {conflicting_block}"
    )]
    ConflictingCommitQc {
        replica: ReplicaId,
        view: View,
        existing_block: BlockId,
        conflicting_block: BlockId,
    },
    #[error("equivocation detector seen_votes capacity ({limit}) exceeded")]
    DetectorSeenVotesFull { limit: usize },
    #[error("equivocation detector evidences capacity ({limit}) exceeded")]
    DetectorEvidencesFull { limit: usize },
    #[error("equivocation detector flagged_byzantine capacity ({limit}) exceeded")]
    DetectorFlaggedFull { limit: usize },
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
    pub(super) view: View,
    phase: Phase,
    pub(super) block_id: BlockId,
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

/// كاشف ازدواجية حتمي محدود السعة يرصد كل نسخة تصوّت لكتلتين متعارضتين في نفس `(view, phase)`
/// مع إخلاء الجولات القديمة (`prune_before_view`) ورفض مغلق عند امتلاء السقف.
#[derive(Debug, Clone)]
pub struct EquivocationDetector {
    seen_votes: BTreeMap<(View, ReplicaId, Phase), BlockId>,
    evidences: Vec<EquivocationEvidence>,
    flagged_byzantine: BTreeSet<ReplicaId>,
    max_seen_votes: usize,
    max_evidences: usize,
}

impl Default for EquivocationDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl EquivocationDetector {
    /// السقف الافتراضي لعدد الأصوات المتتبَّعة قبل الحاجة لتقليم الجولات القديمة.
    pub const DEFAULT_MAX_SEEN_VOTES: usize = 4_096;
    /// السقف الافتراضي لعدد أدلة الازدواجية المخزَّنة.
    pub const DEFAULT_MAX_EVIDENCES: usize = 512;

    pub fn new() -> Self {
        Self {
            seen_votes: BTreeMap::new(),
            evidences: Vec::new(),
            flagged_byzantine: BTreeSet::new(),
            max_seen_votes: Self::DEFAULT_MAX_SEEN_VOTES,
            max_evidences: Self::DEFAULT_MAX_EVIDENCES,
        }
    }

    /// ينشئ كاشف ازدواجية بحدود سعة صريحة غير صفرية (`max_seen_votes`, `max_evidences`).
    pub fn try_new(max_seen_votes: usize, max_evidences: usize) -> Result<Self, BftConfigError> {
        if max_seen_votes == 0 {
            return Err(BftConfigError::InvalidDetectorLimit {
                field: "max_seen_votes",
            });
        }
        if max_evidences == 0 {
            return Err(BftConfigError::InvalidDetectorLimit {
                field: "max_evidences",
            });
        }
        Ok(Self {
            seen_votes: BTreeMap::new(),
            evidences: Vec::new(),
            flagged_byzantine: BTreeSet::new(),
            max_seen_votes,
            max_evidences,
        })
    }

    /// يفحص صوتًا واردًا ويعيد `Ok(Some(EquivocationEvidence))` فور رصد تصويت متعارض،
    /// أو يرفض مغلقًا بخطأ سعة مكتوب دون توسيع الذاكرة عند بلوغ أي سقف.
    pub fn observe(&mut self, vote: &Vote) -> Result<Option<EquivocationEvidence>, BftError> {
        let key = (vote.view, vote.voter, vote.phase);
        if let Some(&first_block) = self.seen_votes.get(&key) {
            if first_block != vote.block_id {
                if self.evidences.len() >= self.max_evidences {
                    return Err(BftError::DetectorEvidencesFull {
                        limit: self.max_evidences,
                    });
                }
                if !self.flagged_byzantine.contains(&vote.voter)
                    && self.flagged_byzantine.len() >= SignerSet::MAX_NODES
                {
                    return Err(BftError::DetectorFlaggedFull {
                        limit: SignerSet::MAX_NODES,
                    });
                }
                let evidence = EquivocationEvidence {
                    replica: vote.voter,
                    view: vote.view,
                    phase: vote.phase,
                    first_block,
                    second_block: vote.block_id,
                };
                self.flagged_byzantine.insert(vote.voter);
                self.evidences.push(evidence);
                return Ok(Some(evidence));
            }
            return Ok(None);
        }
        if self.seen_votes.len() >= self.max_seen_votes {
            return Err(BftError::DetectorSeenVotesFull {
                limit: self.max_seen_votes,
            });
        }
        self.seen_votes.insert(key, vote.block_id);
        Ok(None)
    }

    /// يزيل جميع الأصوات المسجّلة في جولات أقدم تمامًا من `min_view` ويعيد عدد المدخلات المحذوفة.
    pub fn prune_before_view(&mut self, min_view: View) -> usize {
        let before = self.seen_votes.len();
        self.seen_votes = self
            .seen_votes
            .split_off(&(min_view, ReplicaId::new(0), Phase::Prepare));
        before - self.seen_votes.len()
    }

    pub const fn max_seen_votes(&self) -> usize {
        self.max_seen_votes
    }

    pub const fn max_evidences(&self) -> usize {
        self.max_evidences
    }

    pub fn seen_votes_len(&self) -> usize {
        self.seen_votes.len()
    }

    pub fn evidences(&self) -> &[EquivocationEvidence] {
        &self.evidences
    }

    pub fn flagged_byzantine(&self) -> &BTreeSet<ReplicaId> {
        &self.flagged_byzantine
    }
}
