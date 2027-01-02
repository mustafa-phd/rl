//! دوال نسخ السجل وتثبيت الالتزام واللقطات ومعالجة النبضات ورسائل RPC لـ [`RaftNode`].

use std::sync::Arc;

use crate::dst_primitives::NodeSet;

use super::super::cluster::TraceEvent;
use super::super::sim_kernel::{Network, NodeId, Rng, TickClock};
use super::{EMPTY_LOG_ENTRIES, HEARTBEAT_INTERVAL, LogEntry, RaftNode, RoleState, Rpc, RpcCtx};

impl RaftNode {
    pub(super) fn broadcast_append_entries(
        &mut self,
        clock: &impl TickClock,
        net: &mut impl Network,
    ) {
        let read_round = match &mut self.role_state {
            RoleState::Leader(leader) => {
                leader.heartbeat_deadline = clock.try_deadline_after(HEARTBEAT_INTERVAL).ok();
                leader.read_round
            }
            _ => return,
        };
        let RoleState::Leader(ref leader) = self.role_state else {
            return;
        };
        // جدول بحث خطّي على المكدّس (بحد أقصى عدد عقد العنقود) لإزالة تخصيص BTreeMap على الكومة.
        let mut suffix_cache: [Option<(usize, Arc<[LogEntry]>)>; NodeSet::MAX_NODES] =
            [const { None }; NodeSet::MAX_NODES];
        let mut suffix_cache_len = 0usize;
        for &peer in &self.peers {
            let Some(&next_idx) = leader.next_index.get(peer.get()) else {
                continue;
            };
            if next_idx <= self.snapshot_index {
                net.send(
                    self.id,
                    peer,
                    Rpc::InstallSnapshot {
                        term: self.current_term.current(),
                        leader_id: self.id,
                        last_included_index: self.snapshot_index,
                        last_included_term: self.snapshot_term,
                        snapshot_data: Arc::clone(&self.snapshot_data),
                    },
                );
                continue;
            }
            let prev_log_index = next_idx.saturating_sub(1);
            let prev_log_term = self.term_at(prev_log_index).unwrap_or(0);
            let entries = if next_idx <= self.last_log_index() {
                if let Some((_, cached)) = suffix_cache
                    .get(..suffix_cache_len)
                    .unwrap_or_default()
                    .iter()
                    .flatten()
                    .find(|(idx, _)| *idx == next_idx)
                {
                    Arc::clone(cached)
                } else {
                    let start = next_idx - self.snapshot_index - 1;
                    let suffix: Arc<[LogEntry]> =
                        self.log.range(start..).map(LogEntry::share).collect();
                    if let Some(slot) = suffix_cache.get_mut(suffix_cache_len) {
                        *slot = Some((next_idx, Arc::clone(&suffix)));
                        suffix_cache_len += 1;
                    }
                    suffix
                }
            } else {
                Arc::clone(&EMPTY_LOG_ENTRIES)
            };
            net.send(
                self.id,
                peer,
                Rpc::AppendEntries {
                    term: self.current_term.current(),
                    leader_id: self.id,
                    prev_log_index,
                    prev_log_term,
                    entries,
                    leader_commit: self.commit_index,
                    read_round,
                },
            );
        }
    }

    pub(super) fn apply_committed(&mut self, clock: &impl TickClock, trace: &mut Vec<TraceEvent>) {
        while self.last_applied < self.commit_index {
            let next_index = self.last_applied + 1;
            let Some(entry) = self.entry_at(next_index) else {
                break;
            };
            let term = entry.term;
            let shared = entry.share();
            self.last_applied = next_index;
            self.applied.push(shared);
            trace.push(TraceEvent::Committed {
                tick: clock.now(),
                node: self.id,
                index: self.last_applied,
                term,
            });
        }
    }

    pub(super) fn advance_leader_commit(
        &mut self,
        clock: &impl TickClock,
        trace: &mut Vec<TraceEvent>,
    ) {
        let RoleState::Leader(ref leader) = self.role_state else {
            return;
        };
        let quorum = self.quorum();
        let start = self.commit_index.max(self.snapshot_index) + 1;
        let mut new_commit = None;
        for idx in (start..=self.last_log_index()).rev() {
            // قاعدة Raft §5.4.2: لا يلتزم القائد مباشرةً إلا بمداخل من دورته الحالية
            if self.term_at(idx) != Some(self.current_term.current()) {
                continue;
            }
            let replicated = 1 + self
                .peers
                .iter()
                .filter(|&&peer| {
                    leader
                        .match_index
                        .get(peer.get())
                        .is_some_and(|&m| m >= idx)
                })
                .count();
            if replicated >= quorum {
                new_commit = Some(idx);
                break;
            }
        }
        if let Some(idx) = new_commit {
            self.commit_index = idx;
            self.apply_committed(clock, trace);
        }
    }

    pub fn on_tick(
        &mut self,
        clock: &impl TickClock,
        rng: &mut impl Rng,
        net: &mut impl Network,
        trace: &mut Vec<TraceEvent>,
    ) {
        let now = clock.now();
        match &self.role_state {
            RoleState::Follower | RoleState::PreCandidate { .. } | RoleState::Candidate { .. } => {
                if self
                    .election_deadline
                    .is_some_and(|deadline| now >= deadline.as_ticks())
                {
                    self.start_pre_vote(clock, rng, net, trace);
                }
            }
            RoleState::Leader(leader) => {
                if leader
                    .heartbeat_deadline
                    .is_some_and(|deadline| now >= deadline.as_ticks())
                {
                    self.broadcast_append_entries(clock, net);
                }
            }
        }
    }

    pub fn handle_rpc(
        &mut self,
        from: NodeId,
        rpc: Rpc,
        clock: &impl TickClock,
        rng: &mut impl Rng,
        net: &mut impl Network,
        trace: &mut Vec<TraceEvent>,
    ) {
        if from.get() >= self.cluster_size {
            return;
        }
        let mut ctx = RpcCtx {
            clock,
            rng,
            net,
            trace,
        };
        match rpc {
            Rpc::PreVoteRequest(req) => self.handle_pre_vote_request(from, req, &mut ctx),
            Rpc::PreVoteResponse {
                term,
                next_term,
                vote_granted,
            } => self.handle_pre_vote_response(from, term, next_term, vote_granted, &mut ctx),
            Rpc::RequestVote(req) => self.handle_request_vote(from, req, &mut ctx),
            Rpc::RequestVoteReply { term, vote_granted } => {
                self.handle_request_vote_reply(from, term, vote_granted, &mut ctx)
            }
            Rpc::AppendEntries {
                term,
                leader_id: _,
                prev_log_index,
                prev_log_term,
                entries,
                leader_commit,
                read_round,
            } => self.handle_append_entries(
                from,
                term,
                prev_log_index,
                prev_log_term,
                &entries,
                leader_commit,
                read_round,
                &mut ctx,
            ),
            Rpc::AppendEntriesReply {
                term,
                success,
                match_index,
                read_round,
            } => self.handle_append_entries_reply(
                from,
                term,
                success,
                match_index,
                read_round,
                &mut ctx,
            ),
            Rpc::InstallSnapshot {
                term,
                leader_id: _,
                last_included_index,
                last_included_term,
                snapshot_data,
            } => self.handle_install_snapshot(
                from,
                term,
                last_included_index,
                last_included_term,
                snapshot_data,
                &mut ctx,
            ),
            Rpc::InstallSnapshotReply { term, match_index } => {
                self.handle_install_snapshot_reply(from, term, match_index, &mut ctx)
            }
        }
    }

    fn send_append_entries_reply(
        &self,
        to: NodeId,
        success: bool,
        match_index: usize,
        read_round: u64,
        net: &mut impl Network,
    ) {
        net.send(
            self.id,
            to,
            Rpc::AppendEntriesReply {
                term: self.current_term.current(),
                success,
                match_index,
                read_round,
            },
        );
    }

    fn send_install_snapshot_reply(&self, to: NodeId, match_index: usize, net: &mut impl Network) {
        net.send(
            self.id,
            to,
            Rpc::InstallSnapshotReply {
                term: self.current_term.current(),
                match_index,
            },
        );
    }

    fn accept_leader_term<C: TickClock, R: Rng, N: Network>(
        &mut self,
        term: u64,
        ctx: &mut RpcCtx<'_, C, R, N>,
    ) -> bool {
        if term > self.current_term.current() {
            self.step_down(term, ctx.clock, ctx.rng, ctx.trace);
        }
        if term < self.current_term.current() {
            return false;
        }
        self.role_state = RoleState::Follower;
        self.last_leader_contact = Some(ctx.clock.now());
        self.reset_election_deadline(ctx.clock, ctx.rng);
        true
    }

    fn record_follower_match<C: TickClock, R: Rng, N: Network>(
        &mut self,
        from: NodeId,
        match_index: usize,
        ctx: &mut RpcCtx<'_, C, R, N>,
    ) -> bool {
        let RoleState::Leader(ref mut leader) = self.role_state else {
            return false;
        };
        let Some(match_slot) = leader.match_index.get_mut(from.get()) else {
            return false;
        };
        let new_match = (*match_slot).max(match_index);
        *match_slot = new_match;
        if let Some(next_slot) = leader.next_index.get_mut(from.get()) {
            *next_slot = new_match + 1;
        }
        self.advance_leader_commit(ctx.clock, ctx.trace);
        true
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_append_entries<C: TickClock, R: Rng, N: Network>(
        &mut self,
        from: NodeId,
        term: u64,
        prev_log_index: usize,
        prev_log_term: u64,
        entries: &[LogEntry],
        leader_commit: usize,
        read_round: u64,
        ctx: &mut RpcCtx<'_, C, R, N>,
    ) {
        if !self.accept_leader_term(term, ctx) {
            self.send_append_entries_reply(from, false, 0, read_round, ctx.net);
            return;
        }

        let last_new_index = prev_log_index + entries.len();
        if prev_log_index < self.snapshot_index {
            if last_new_index <= self.snapshot_index {
                self.send_append_entries_reply(
                    from,
                    true,
                    self.snapshot_index,
                    read_round,
                    ctx.net,
                );
                return;
            }
            let snap_offset = self.snapshot_index - prev_log_index - 1;
            if entries
                .get(snap_offset)
                .is_none_or(|entry| entry.term != self.snapshot_term)
            {
                self.send_append_entries_reply(from, false, 0, read_round, ctx.net);
                return;
            }
        } else if self.term_at(prev_log_index) != Some(prev_log_term) {
            self.send_append_entries_reply(from, false, 0, read_round, ctx.net);
            return;
        }

        // قواعد Raft Figure 2 (3-5): حذف التعارضات فقط مع مراعاة إزاحة snapshot_index
        for (offset, entry) in entries.iter().enumerate() {
            let idx = prev_log_index + 1 + offset;
            if idx <= self.snapshot_index {
                continue;
            }
            let local_idx = idx - self.snapshot_index - 1;
            if let Some(existing) = self.log.get(local_idx) {
                if existing.term == entry.term {
                    continue;
                }
                self.log.truncate(local_idx);
            }
            let tail = entries.get(offset..).unwrap_or_default();
            self.log.reserve(tail.len());
            self.log.extend(tail.iter().map(LogEntry::share));
            break;
        }

        let new_commit = leader_commit.min(last_new_index);
        if new_commit > self.commit_index {
            self.commit_index = new_commit;
            self.apply_committed(ctx.clock, ctx.trace);
        }
        self.send_append_entries_reply(from, true, last_new_index, read_round, ctx.net);
    }

    fn handle_append_entries_reply<C: TickClock, R: Rng, N: Network>(
        &mut self,
        from: NodeId,
        term: u64,
        success: bool,
        match_index: usize,
        read_round: u64,
        ctx: &mut RpcCtx<'_, C, R, N>,
    ) {
        let current_term = self.current_term.current();
        if term > current_term {
            self.step_down(term, ctx.clock, ctx.rng, ctx.trace);
            return;
        }
        if term != current_term || from.get() >= self.cluster_size {
            return;
        }
        if success {
            if !self.record_follower_match(from, match_index, ctx) {
                return;
            }
            let quorum = self.quorum();
            let committed_in_term = self.has_committed_in_current_term();
            let commit_index = self.commit_index;
            let current_term = self.current_term.current();
            if let RoleState::Leader(ref mut leader) = self.role_state
                && read_round > 0
                && read_round == leader.read_round
            {
                leader.read_acks.insert(from.get());
                if leader.read_acks.len() >= quorum && committed_in_term {
                    leader.read_index = leader.read_index.max(commit_index);
                    leader.read_confirmed_term = current_term;
                    leader.read_confirmed_round = leader.read_confirmed_round.max(read_round);
                }
            }
        } else if let RoleState::Leader(ref mut leader) = self.role_state
            && let (Some(&matched), Some(next)) = (
                leader.match_index.get(from.get()),
                leader.next_index.get_mut(from.get()),
            )
        {
            let min_next = matched + 1;
            *next = (*next).saturating_sub(1).max(min_next);
        }
    }

    fn handle_install_snapshot<C: TickClock, R: Rng, N: Network>(
        &mut self,
        from: NodeId,
        term: u64,
        last_included_index: usize,
        last_included_term: u64,
        snapshot_data: Arc<[LogEntry]>,
        ctx: &mut RpcCtx<'_, C, R, N>,
    ) {
        if !self.accept_leader_term(term, ctx) {
            self.send_install_snapshot_reply(from, self.snapshot_index, ctx.net);
            return;
        }
        if last_included_index <= self.snapshot_index || last_included_index <= self.commit_index {
            self.send_install_snapshot_reply(
                from,
                self.commit_index.max(self.snapshot_index),
                ctx.net,
            );
            return;
        }

        // إن كان السجل الحالي يطابق (last_included_index, last_included_term) نحتفظ باللاحقة
        if self.term_at(last_included_index) == Some(last_included_term) {
            self.log.drain(..last_included_index - self.snapshot_index);
        } else {
            self.log.clear();
        }

        self.snapshot_index = last_included_index;
        self.snapshot_term = last_included_term;
        self.commit_index = self.commit_index.max(last_included_index);
        self.last_applied = last_included_index;
        self.applied = snapshot_data.iter().map(LogEntry::share).collect();
        self.snapshot_data = snapshot_data;

        ctx.trace.push(TraceEvent::SnapshotInstalled {
            tick: ctx.clock.now(),
            node: self.id,
            last_included_index,
            last_included_term,
        });
        self.send_install_snapshot_reply(from, self.snapshot_index, ctx.net);
    }

    fn handle_install_snapshot_reply<C: TickClock, R: Rng, N: Network>(
        &mut self,
        from: NodeId,
        term: u64,
        match_index: usize,
        ctx: &mut RpcCtx<'_, C, R, N>,
    ) {
        let current_term = self.current_term.current();
        if term > current_term {
            self.step_down(term, ctx.clock, ctx.rng, ctx.trace);
        } else if term == current_term && from.get() < self.cluster_size {
            self.record_follower_match(from, match_index, ctx);
        }
    }
}
