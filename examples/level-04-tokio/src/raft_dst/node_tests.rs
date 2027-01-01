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

#[test]
fn raft_node_terms_and_deadlines_fail_closed_at_u64_max() {
    let (mut clock, mut rng, _net, _trace) = test_sim_env(77_001);

    // 1. try_new fails closed with ClockOverflow when clock.now() + timeout overflows u64::MAX.
    clock.advance(u64::MAX);
    assert_eq!(
        RaftNode::try_new(nid(0), 3, &clock, &mut rng).unwrap_err(),
        SimConfigError::ClockOverflow
    );

    // 2. Term boundary: u64::MAX - 1 advances to u64::MAX, then u64::MAX fails closed without panic/wrap.
    let (mut clock, mut rng, mut net, mut trace) = test_sim_env(77_002);
    let mut node = RaftNode::try_new(nid(0), 3, &clock, &mut rng).expect("valid node");
    node.current_term = CheckedMonotonicCounter::new(u64::MAX - 1);
    node.start_pre_vote(&clock, &mut rng, &mut net, &mut trace);
    assert_eq!(node.role(), Role::PreCandidate);
    assert_eq!(node.current_term(), u64::MAX - 1);

    node.handle_rpc(
        nid(1),
        Rpc::PreVoteResponse {
            term: u64::MAX - 1,
            next_term: u64::MAX,
            vote_granted: true,
        },
        &clock,
        &mut rng,
        &mut net,
        &mut trace,
    );
    assert_eq!(node.role(), Role::Candidate);
    assert_eq!(node.current_term(), u64::MAX);

    // At u64::MAX, start_pre_vote, start_election, and handle_pre_vote_response fail closed cleanly.
    let trace_len_before = trace.len();
    node.start_pre_vote(&clock, &mut rng, &mut net, &mut trace);
    node.start_election(&clock, &mut rng, &mut net, &mut trace);
    node.handle_rpc(
        nid(2),
        Rpc::PreVoteResponse {
            term: u64::MAX,
            next_term: u64::MAX,
            vote_granted: true,
        },
        &clock,
        &mut rng,
        &mut net,
        &mut trace,
    );
    assert_eq!(node.current_term(), u64::MAX);
    assert_eq!(node.role(), Role::Candidate);
    assert_eq!(trace.len(), trace_len_before);
    assert_eq!(node.election_deadline, None);

    // 3. Clock at u64::MAX: leader heartbeat and follower election deadlines disarm instead of overflowing.
    clock.advance(u64::MAX);
    node.become_leader(&clock, &mut net, &mut trace);
    assert_eq!(node.role(), Role::Leader);
    assert_eq!(node.heartbeat_deadline(), None);
    node.on_tick(&clock, &mut rng, &mut net, &mut trace);
    assert_eq!(node.current_term(), u64::MAX);
}
