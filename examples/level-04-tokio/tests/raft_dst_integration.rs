#![cfg(test)]
#![allow(unused_imports)]
#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::sync::Arc;

use level_04_tokio::bft_dst::{
    BftCluster, BftError, BlockId, Phase, Proposal, QuorumCertificate, ReplicaId, SignerSet, View,
};
use level_04_tokio::dst_primitives::NodeSet;
use level_04_tokio::raft_dst::*;

const fn nid(raw: usize) -> NodeId {
    NodeId::new(raw)
}

#[path = "raft_dst_integration/safety_tests.rs"]
mod safety_tests;
#[path = "raft_dst_integration/snapshot_and_api_tests.rs"]
mod snapshot_and_api_tests;
