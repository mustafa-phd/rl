//! دوال الانتخاب والتصويت المسبق وتسييج القراءة لـ [`RaftNode`].

use std::sync::Arc;

use crate::dst_primitives::NodeSet;

use super::super::cluster::TraceEvent;
use super::super::sim_kernel::{Network, NodeId, Rng, TickClock};
use super::{
    ELECTION_TIMEOUT_MAX, ELECTION_TIMEOUT_MIN, HEARTBEAT_INTERVAL, LeaderState, LogEntry,
    PreVoteRequest, RaftNode, RequestVote, RoleState, Rpc, RpcCtx,
};

impl RaftNode {
    pub(super) fn reset_election_deadline(&mut self, clock: &impl TickClock, rng: &mut impl Rng) {
        let timeout = rng.gen_range(ELECTION_TIMEOUT_MIN, ELECTION_TIMEOUT_MAX + 1);
        self.election_deadline = clock.try_deadline_after(timeout).ok();
    }

    pub(super) fn step_down(
        &mut self,
        new_term: u64,
        clock: &impl TickClock,
        rng: &mut impl Rng,
        trace: &mut Vec<TraceEvent>,
    ) {
        let old_term = self.current_term.current();
        self.current_term.advance_past(new_term);
        self.role_state = RoleState::Follower;
        self.voted_for = None;
        self.reset_election_deadline(clock, rng);
        trace.push(TraceEvent::SteppedDown {
            tick: clock.now(),
            node: self.id,
            old_term,
            new_term: self.current_term.current(),
        });
    }

    /// يبدأ مرحلة التصويت المسبق (`Pre-Vote` — Raft §9.6) دون رفع `current_term`
    /// حتى لا تُزعزع عقدة معزولة استقرار قائد سليم عند التئام الانقسام.
    pub fn start_pre_vote(
        &mut self,
        clock: &impl TickClock,
        rng: &mut impl Rng,
        net: &mut impl Network,
        trace: &mut Vec<TraceEvent>,
    ) {
        let Ok(next_term) = self.current_term.try_peek_next() else {
            self.election_deadline = None;
            return;
        };
        let mut pre_votes_received = NodeSet::new();
        pre_votes_received.insert(self.id.get());
        let reached_quorum = pre_votes_received.len() >= self.quorum();
        self.role_state = RoleState::PreCandidate { pre_votes_received };
        self.reset_election_deadline(clock, rng);

        trace.push(TraceEvent::PreVoteStarted {
            tick: clock.now(),
            node: self.id,
            next_term,
        });

        if reached_quorum {
            self.start_election(clock, rng, net, trace);
            return;
        }

        let req = PreVoteRequest {
            next_term,
            candidate_id: self.id,
            last_log_index: self.last_log_index(),
            last_log_term: self.last_log_term(),
        };
        for &peer in &self.peers {
            net.send(self.id, peer, Rpc::PreVoteRequest(req));
        }
    }

    pub fn start_election(
        &mut self,
        clock: &impl TickClock,
        rng: &mut impl Rng,
        net: &mut impl Network,
        trace: &mut Vec<TraceEvent>,
    ) {
        let Ok(new_term) = self.current_term.try_increment() else {
            self.election_deadline = None;
            return;
        };
        self.voted_for = Some(self.id);
        let mut votes_received = NodeSet::new();
        votes_received.insert(self.id.get());
        let reached_quorum = votes_received.len() >= self.quorum();
        self.role_state = RoleState::Candidate { votes_received };
        self.reset_election_deadline(clock, rng);

        trace.push(TraceEvent::ElectionStarted {
            tick: clock.now(),
            node: self.id,
            term: new_term,
        });

        if reached_quorum {
            self.become_leader(clock, net, trace);
            return;
        }

        let req = RequestVote {
            term: new_term,
            candidate_id: self.id,
            last_log_index: self.last_log_index(),
            last_log_term: self.last_log_term(),
        };
        for &peer in &self.peers {
            net.send(self.id, peer, Rpc::RequestVote(req));
        }
    }

    pub(super) fn become_leader(
        &mut self,
        clock: &impl TickClock,
        net: &mut impl Network,
        trace: &mut Vec<TraceEvent>,
    ) {
        let next = self.last_log_index() + 1;
        let current_term = self.current_term.current();
        // قاعدة Raft §8: إلحاق مدخل No-Op داخلي بدورة القائد الحالية قبل بث AppendEntries
        // لتثبيت commit_index والمداخل السابقة دون انتظار كتابة عميل جديدة
        self.log.push_back(LogEntry::noop(current_term));
        self.role_state = RoleState::Leader(LeaderState::new(
            self.cluster_size,
            next,
            clock.try_deadline_after(HEARTBEAT_INTERVAL).ok(),
        ));

        trace.push(TraceEvent::LeaderElected {
            tick: clock.now(),
            node: self.id,
            term: current_term,
        });

        self.advance_leader_commit(clock, trace);
        self.broadcast_append_entries(clock, net);
    }

    pub fn append_client_command(
        &mut self,
        command: impl Into<Arc<str>>,
        clock: &impl TickClock,
        net: &mut impl Network,
        trace: &mut Vec<TraceEvent>,
    ) -> Option<usize> {
        if !matches!(self.role_state, RoleState::Leader(_)) {
            return None;
        }
        self.log
            .push_back(LogEntry::command(self.current_term.current(), command));
        let idx = self.last_log_index();
        self.advance_leader_commit(clock, trace);
        self.broadcast_append_entries(clock, net);
        Some(idx)
    }

    /// يبدأ جولة تسييج قراءة خطّية (`ReadIndex`): لا تُؤكَّد القراءة إلا بعد التزام الدورة الحالية
    /// وتأكيد نصاب في نفس الدورة وتطبيق المداخل حتى `read_index`.
    pub fn begin_read_fence(
        &mut self,
        clock: &impl TickClock,
        net: &mut impl Network,
    ) -> Option<u64> {
        let quorum = self.quorum();
        let committed_in_term = self.has_committed_in_current_term();
        let commit_index = self.commit_index;
        let current_term = self.current_term.current();
        let round = {
            let RoleState::Leader(ref mut leader) = self.role_state else {
                return None;
            };
            let next_round = leader.read_round.checked_add(1)?;
            leader.read_round = next_round;
            leader.read_index = commit_index;
            leader.read_acks = NodeSet::new();
            leader.read_acks.insert(self.id.get());
            if leader.read_acks.len() >= quorum && committed_in_term {
                leader.read_index = leader.read_index.max(commit_index);
                leader.read_confirmed_term = current_term;
                leader.read_confirmed_round = leader.read_confirmed_round.max(leader.read_round);
            }
            leader.read_round
        };
        self.broadcast_append_entries(clock, net);
        Some(round)
    }

    pub fn is_read_fence_confirmed(&self, round: u64) -> bool {
        let RoleState::Leader(ref leader) = self.role_state else {
            return false;
        };
        round > 0
            && self.has_committed_in_current_term()
            && leader.read_confirmed_term == self.current_term.current()
            && leader.read_confirmed_round >= round
            && self.last_applied >= leader.read_index
    }

    pub(super) fn handle_pre_vote_request<C: TickClock, R: Rng, N: Network>(
        &self,
        from: NodeId,
        req: PreVoteRequest,
        ctx: &mut RpcCtx<'_, C, R, N>,
    ) {
        // قواعد Pre-Vote §9.6: لا يرفع المستقبِل دورته ولا يمس voted_for ولا يرفض قائدًا حيًا
        let current_term = self.current_term.current();
        let leader_active = matches!(self.role_state, RoleState::Leader(_))
            || self
                .last_leader_contact
                .is_some_and(|t| ctx.clock.now().saturating_sub(t) < ELECTION_TIMEOUT_MIN);
        let up_to_date = (req.last_log_term, req.last_log_index)
            >= (self.last_log_term(), self.last_log_index());
        let grant = !leader_active && req.next_term > current_term && up_to_date;
        ctx.net.send(
            self.id,
            from,
            Rpc::PreVoteResponse {
                term: current_term,
                next_term: req.next_term,
                vote_granted: grant,
            },
        );
    }

    pub(super) fn handle_pre_vote_response<C: TickClock, R: Rng, N: Network>(
        &mut self,
        from: NodeId,
        term: u64,
        next_term: u64,
        vote_granted: bool,
        ctx: &mut RpcCtx<'_, C, R, N>,
    ) {
        if from.get() >= self.cluster_size {
            return;
        }
        let current_term = self.current_term.current();
        if term > current_term {
            self.step_down(term, ctx.clock, ctx.rng, ctx.trace);
            return;
        }
        if vote_granted
            && term <= current_term
            && self
                .current_term
                .try_peek_next()
                .is_ok_and(|expected| next_term == expected)
        {
            let quorum = self.quorum();
            let reached_quorum = match &mut self.role_state {
                RoleState::PreCandidate { pre_votes_received } => {
                    pre_votes_received.insert(from.get());
                    pre_votes_received.len() >= quorum
                }
                _ => false,
            };
            if reached_quorum {
                self.start_election(ctx.clock, ctx.rng, ctx.net, ctx.trace);
            }
        }
    }

    pub(super) fn handle_request_vote<C: TickClock, R: Rng, N: Network>(
        &mut self,
        from: NodeId,
        req: RequestVote,
        ctx: &mut RpcCtx<'_, C, R, N>,
    ) {
        if req.term > self.current_term.current() {
            self.step_down(req.term, ctx.clock, ctx.rng, ctx.trace);
        }
        let current_term = self.current_term.current();
        let up_to_date = (req.last_log_term, req.last_log_index)
            >= (self.last_log_term(), self.last_log_index());
        let can_vote = self.voted_for.is_none() || self.voted_for == Some(req.candidate_id);
        let grant = req.term == current_term && can_vote && up_to_date;
        if grant {
            self.voted_for = Some(req.candidate_id);
            self.reset_election_deadline(ctx.clock, ctx.rng);
        }
        ctx.net.send(
            self.id,
            from,
            Rpc::RequestVoteReply {
                term: current_term,
                vote_granted: grant,
            },
        );
    }

    pub(super) fn handle_request_vote_reply<C: TickClock, R: Rng, N: Network>(
        &mut self,
        from: NodeId,
        term: u64,
        vote_granted: bool,
        ctx: &mut RpcCtx<'_, C, R, N>,
    ) {
        if from.get() >= self.cluster_size {
            return;
        }
        let current_term = self.current_term.current();
        if term > current_term {
            self.step_down(term, ctx.clock, ctx.rng, ctx.trace);
            return;
        }
        if term == current_term && vote_granted {
            let quorum = self.quorum();
            let reached_quorum = match &mut self.role_state {
                RoleState::Candidate { votes_received } => {
                    votes_received.insert(from.get());
                    votes_received.len() >= quorum
                }
                _ => false,
            };
            if reached_quorum {
                self.become_leader(ctx.clock, ctx.net, ctx.trace);
            }
        }
    }
}
