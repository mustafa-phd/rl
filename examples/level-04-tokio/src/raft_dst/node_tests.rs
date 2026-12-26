#[allow(unused_imports)]
use super::*;
use crate::raft_dst::sim_kernel::{
    FaultConfig, ScheduledEvent, SimClock, SimConfigError, SimNetwork, SimRng,
};

const fn nid(raw: usize) -> NodeId {
    NodeId::new(raw)
}

fn drain_ready(net: &mut SimNetwork, now: u64) -> Vec<ScheduledEvent> {
    let mut out = Vec::new();
    net.drain_ready_into(now, &mut out);
    out
}

fn leader_state(node: &RaftNode) -> &LeaderState {
    match &node.role_state {
        RoleState::Leader(leader) => leader,
        other => panic!("expected Leader state, got {other:?}"),
    }
}

fn leader_state_mut(node: &mut RaftNode) -> &mut LeaderState {
    match &mut node.role_state {
        RoleState::Leader(leader) => leader,
        other => panic!("expected Leader state, got {other:?}"),
    }
}

fn test_sim_env(seed: u64) -> (SimClock, SimRng, SimNetwork, Vec<TraceEvent>) {
    let clock = SimClock::new();
    let rng = SimRng::new(seed);
    let net = SimNetwork::try_new(
        seed,
        FaultConfig {
            drop_percent: 0,
            min_delay: 1,
            max_delay: 1,
        },
    )
    .expect("valid network");
    (clock, rng, net, Vec::new())
}

#[path = "node_tests/tests_append.rs"]
mod tests_append;
#[path = "node_tests/tests_election.rs"]
mod tests_election;
