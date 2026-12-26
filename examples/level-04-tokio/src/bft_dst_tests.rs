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

#[path = "bft_dst_tests/tests_consensus.rs"]
mod tests_consensus;
#[path = "bft_dst_tests/tests_hardening.rs"]
mod tests_hardening;
