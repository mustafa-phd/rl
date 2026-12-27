//! محاكاة حتمية لخوارزمية الإجماع **Raft** مع حقن الأعطال (**DST**) بصفر تبعيات خارجية.
//!
//! تعتمد الوحدة بالكامل على هياكل بيانات حتمية من المكتبة القياسية (`BTreeMap` و `BTreeSet`
//! و `BinaryHeap` و `VecDeque` و `Vec`) وعزل الوقت والشبكة والعشوائية خلف سمات (`TickClock` و `Network` و `Rng`)
//! لضمان إعادة إنتاج مطابقة بتًّا لبت داخل بيئة المحاكاة أحادية الخيط.
//!
//! الوحدات الفرعية:
//! - [`sim_kernel`]: نواة المحاكاة الحتمية (`TickClock`، `Rng`، `Network`، `SimClock`، `SimRng`، `SimNetwork`، `FaultConfig`).
//! - [`node`]: آلة حالات عقدة Raft (`RaftNode`، `LogEntry`، `LogPayload`، `Role`، `Rpc`، `PreVoteRequest`، `RequestVote`).
//! - [`cluster`]: منسّق العنقود المحاكى وسجل الأحداث وفحص الثوابت (`SimCluster`، `TraceEvent`).

pub mod cluster;
pub mod node;
pub mod sim_kernel;

pub use cluster::{InvariantViolation, SimCluster, TraceEvent};
pub use node::{LogEntry, LogPayload, PreVoteRequest, RaftNode, RequestVote, Role, Rpc};
pub use sim_kernel::{
    FaultConfig, Network, NetworkStats, NodeId, Rng, SimClock, SimConfigError, SimNetwork, SimRng,
    TickClock,
};
