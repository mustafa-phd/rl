//! أنواع السجل والأدوار ورسائل RPC وحالة القائد الداخلية لعقدة Raft.

use std::sync::Arc;

use crate::dst_primitives::NodeSet;

use super::super::sim_kernel::NodeId;

/// محتوى مدخل سجل Raft: إما مدخل داخلي فارغ (`NoOp`) يُضاف عند انتخاب القائد لتثبيت الدورة،
/// أو أمر عميل يُطبَّق على آلة الحالات.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LogPayload {
    NoOp,
    Command(Arc<str>),
}

/// مدخل واحد في سجل Raft المنسوخ.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogEntry {
    pub term: u64,
    pub payload: LogPayload,
}

impl LogEntry {
    pub fn noop(term: u64) -> Self {
        Self {
            term,
            payload: LogPayload::NoOp,
        }
    }

    pub fn command(term: u64, command: impl Into<Arc<str>>) -> Self {
        Self {
            term,
            payload: LogPayload::Command(command.into()),
        }
    }

    pub fn is_noop(&self) -> bool {
        matches!(self.payload, LogPayload::NoOp)
    }

    pub fn client_command(&self) -> Option<&str> {
        match &self.payload {
            LogPayload::Command(cmd) => Some(cmd.as_ref()),
            LogPayload::NoOp => None,
        }
    }

    /// ينشئ مقبضًا مشتركًا بـ O(1) لمدخل السجل (ينسخ `term` ويزيد عدّاد `Arc<str>` دون نسخ بايتات الأمر).
    #[must_use]
    pub fn share(&self) -> Self {
        Self {
            term: self.term,
            payload: match &self.payload {
                LogPayload::NoOp => LogPayload::NoOp,
                LogPayload::Command(cmd) => LogPayload::Command(Arc::clone(cmd)),
            },
        }
    }
}

/// دور العقدة في آلة حالات Raft.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Follower,
    PreCandidate,
    Candidate,
    Leader,
}

/// حمولة طلب التصويت المسبق (`Pre-Vote` — Raft §9.6) كقيمة `Copy` خفيفة بلا تخصيص.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PreVoteRequest {
    pub next_term: u64,
    pub candidate_id: NodeId,
    pub last_log_index: usize,
    pub last_log_term: u64,
}

/// حمولة طلب التصويت (`RequestVote`) كقيمة `Copy` خفيفة بلا تخصيص.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestVote {
    pub term: u64,
    pub candidate_id: NodeId,
    pub last_log_index: usize,
    pub last_log_term: u64,
}

/// رسائل Raft RPC الأساسية (التصويت المسبق، الانتخاب، نسخ السجل، لقطة الحالة، وتسييج القراءة).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rpc {
    PreVoteRequest(PreVoteRequest),
    PreVoteResponse {
        term: u64,
        next_term: u64,
        vote_granted: bool,
    },
    RequestVote(RequestVote),
    RequestVoteReply {
        term: u64,
        vote_granted: bool,
    },
    AppendEntries {
        term: u64,
        leader_id: NodeId,
        prev_log_index: usize,
        prev_log_term: u64,
        entries: Arc<[LogEntry]>,
        leader_commit: usize,
        read_round: u64,
    },
    AppendEntriesReply {
        term: u64,
        success: bool,
        match_index: usize,
        read_round: u64,
    },
    InstallSnapshot {
        term: u64,
        leader_id: NodeId,
        last_included_index: usize,
        last_included_term: u64,
        snapshot_data: Arc<[LogEntry]>,
    },
    InstallSnapshotReply {
        term: u64,
        match_index: usize,
    },
}

/// حالة القائد المعزولة داخل [`RoleState::Leader`] بمصفوفات أقران كثيفة وقناع بتّات `NodeSet`.
#[derive(Debug, Clone)]
pub(super) struct LeaderState {
    pub(super) next_index: Vec<usize>,
    pub(super) match_index: Vec<usize>,
    pub(super) heartbeat_deadline: Option<ttl_store::FutureDeadline>,
    pub(super) read_round: u64,
    pub(super) read_acks: NodeSet,
    pub(super) read_confirmed_round: u64,
    pub(super) read_confirmed_term: u64,
    pub(super) read_index: usize,
}

impl LeaderState {
    pub(super) fn new(
        cluster_size: usize,
        next_idx: usize,
        heartbeat_deadline: Option<ttl_store::FutureDeadline>,
    ) -> Self {
        Self {
            next_index: vec![next_idx; cluster_size],
            match_index: vec![0; cluster_size],
            heartbeat_deadline,
            read_round: 0,
            read_acks: NodeSet::new(),
            read_confirmed_round: 0,
            read_confirmed_term: 0,
            read_index: 0,
        }
    }
}

/// تمثيل جبري لدور العقدة يجعل الحالات المتقاطعة غير القانونية غير قابلة للتمثيل وقت الترجمة.
#[derive(Debug, Clone)]
pub(super) enum RoleState {
    Follower,
    PreCandidate { pre_votes_received: NodeSet },
    Candidate { votes_received: NodeSet },
    Leader(LeaderState),
}
