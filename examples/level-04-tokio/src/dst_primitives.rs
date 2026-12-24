//! أوليّات مشتركة لمحاكيات الإجماع الحتمي (`DST`): مولّد [`SplitMix64`] ومجموعة العقد المضغوطة [`NodeSet`].
//!
//! تُشارك هذه الوحدة بين [`crate::raft_dst`] و[`crate::bft_dst`] و[`crate::durable_queue`]
//! بصفر تبعيات إضافية وصفر تخصيص كومة (`Copy` + عمليات بتّية `O(1)`).

/// مولّد أرقام شبه عشوائية حتمي `SplitMix64`: نفس البذرة تُنتج السلسلة نفسها بتًّا لبت دائمًا.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    const GAMMA: u64 = 0x9E37_79B9_7F4A_7C15;
    const MUL_1: u64 = 0xBF58_476D_1CE4_E5B9;
    const MUL_2: u64 = 0x94D0_49BB_1331_11EB;

    /// يُنشئ مولّدًا حتميًا من بذرة `seed`.
    pub const fn new(seed: u64) -> Self {
        Self {
            state: seed ^ Self::GAMMA,
        }
    }

    /// يُنتج القيمة التالية (`u64`) بخطوة خلط SplitMix64 القياسية.
    pub const fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(Self::GAMMA);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(Self::MUL_1);
        z = (z ^ (z >> 27)).wrapping_mul(Self::MUL_2);
        z ^ (z >> 31)
    }
}

/// مجموعة عقد/موقّعين مضغوطة ومشتقّة من `Copy` مدعومة بقناع بتّات `u128` (حتى 128 عقدة).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct NodeSet(u128);

impl NodeSet {
    /// الحد الأقصى لعدد العقد المدعومة في قناع البتّات `u128`.
    pub const MAX_NODES: usize = u128::BITS as usize;

    pub const fn new() -> Self {
        Self(0)
    }

    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub const fn len(self) -> usize {
        self.0.count_ones() as usize
    }

    /// يُدرج عقدة في المجموعة ويعيد `true` إذا كانت جديدة وضمن النطاق `0..MAX_NODES`.
    pub const fn insert(&mut self, node: usize) -> bool {
        if node >= Self::MAX_NODES {
            return false;
        }
        let bit = 1u128 << node;
        let was_absent = (self.0 & bit) == 0;
        self.0 |= bit;
        was_absent
    }

    pub const fn contains(self, node: usize) -> bool {
        node < Self::MAX_NODES && (self.0 & (1u128 << node)) != 0
    }

    /// يتحقّق بعملية بتّية `O(1)` أن جميع الأعضاء ينتمون للنطاق `0..node_count`.
    pub const fn all_within(self, node_count: usize) -> bool {
        if node_count >= Self::MAX_NODES {
            return true;
        }
        let valid_mask = (1u128 << node_count) - 1;
        (self.0 & !valid_mask) == 0
    }
}

/// خطأ بناء [`NodeSet`] عند تمرير معرّف عقدة خارج السعة المدعومة (`0..NodeSet::MAX_NODES`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NodeSetError {
    #[error("node id {node} exceeds NodeSet capacity ({max_nodes})")]
    NodeOutOfRange { node: usize, max_nodes: usize },
}

impl<const N: usize> TryFrom<[usize; N]> for NodeSet {
    type Error = NodeSetError;

    fn try_from(nodes: [usize; N]) -> Result<Self, Self::Error> {
        let mut set = Self::new();
        for node in nodes {
            if node >= Self::MAX_NODES {
                return Err(NodeSetError::NodeOutOfRange {
                    node,
                    max_nodes: Self::MAX_NODES,
                });
            }
            set.insert(node);
        }
        Ok(set)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splitmix64_is_deterministic_for_identical_seeds() {
        let mut a = SplitMix64::new(2026);
        let mut b = SplitMix64::new(2026);
        for _ in 0..32 {
            assert_eq!(a.next_u64(), b.next_u64());
        }
        let mut c = SplitMix64::new(2027);
        assert_ne!(SplitMix64::new(2026).next_u64(), c.next_u64());
    }

    #[test]
    fn node_set_handles_boundary_bits_and_rejects_out_of_range() {
        let mut set = NodeSet::new();
        assert!(set.is_empty());
        assert_eq!(set.len(), 0);
        assert!(set.all_within(0));

        for idx in [0usize, 63, 64, 127] {
            assert!(!set.contains(idx));
            assert!(set.insert(idx));
            assert!(!set.insert(idx));
            assert!(set.contains(idx));
        }
        assert_eq!(set.len(), 4);
        assert!(!set.insert(128));
        assert!(!set.contains(128));
        assert!(!set.all_within(127));
        assert!(set.all_within(128));

        assert_eq!(
            NodeSet::try_from([0, 128]),
            Err(NodeSetError::NodeOutOfRange {
                node: 128,
                max_nodes: NodeSet::MAX_NODES,
            })
        );
    }
}
