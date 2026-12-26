//! # درس 4.6: نصاب الإجماع (`Raft`/`BFT`) واختبار المحاكاة الحتمية (`DST`)
//!
//! - `raft_quorum`: حساب النصاب وأقصى عدد أعطال تعطل (`2f + 1`).
//! - `bft_quorum`: حساب النصاب وأقصى عدد أعطال بيزنطية (`3f + 1`).
//! - `ElectionSafetyTracker`: التحقق من ثابت **Election Safety** (قائد واحد على الأكثر في كل دورة).
//! - `seeded_dst_election_trace`: محاكاة انتخاب حتمية ببذرة ثابتة باستخدام `BTreeMap` و `SplitMix64`
//!   دون `HashMap` أو مصادر عشوائية خارجية.
//!
//! شغّل اختبارات هذه الوحدة:
//! ```text
//! cargo test --manifest-path exercises/Cargo.toml -p ex-04-atomics consensus::
//! ```

use crate::raft::{NodeId, RequestVoteArgs, RequestVoteReply, Role};
use std::collections::{BTreeMap, BTreeSet};

/// احسب `(quorum, max_crash_faults)` لعنقود Raft من `_nodes` عقدة.
///
/// - إذا كان `_nodes == 0`، أعد `None`.
/// - وإلا أعد أصغر نصاب أغلبية يضمن تقاطع أي نصابين في عقدة واحدة على الأقل (`2 * q > n`)
///   مع أقصى عدد أعطال تعطل (`CFT`) يتحمّله العنقود.
pub fn raft_quorum(_nodes: usize) -> Option<(usize, usize)> {
    todo!("احسب نصاب الأغلبية وأقصى عدد أعطال تعطل لـ Raft")
}

/// احسب `(quorum, max_byzantine_faults)` لنظام BFT بعُرف PBFT/HotStuff من `_nodes` عقدة.
///
/// - إذا كان `_nodes < 4`، أعد `None` (لا يمكن تحمّل أي عقدة بيزنطية بأقل من 4 عقد).
/// - وإلا اعتمد صيغة PBFT/HotStuff القياسية: `f = (n - 1) / 3` و `q = n - f`.
/// - يضمن `q = n - f` تقاطع أي نصابين في عقدة صادقة واحدة على الأقل
///   (`2 * q - n = n - 2 * f >= f + 1`) مع حفظ الحيوية (`Liveness`) عند صمت `f` عقدة.
/// - عندما يكون `n = 3 * f + 3` (مثل `n = 6` أو `n = 9`) يكون `q = n - f` أكبر بواحد من
///   الحد الأدنى الرياضي للتقاطع `ceil((n + f + 1) / 2)`؛ وهذا هو العُرف المعتمد هنا وفي
///   PBFT/HotStuff (`n = 6 -> Some((5, 1))`, `n = 9 -> Some((7, 2))`).
pub fn bft_quorum(_nodes: usize) -> Option<(usize, usize)> {
    todo!("احسب نصاب BFT بعُرف PBFT/HotStuff: f = (n - 1) / 3 و q = n - f")
}

/// مولّد أرقام شبه عشوائية حتمي (`SplitMix64`) مخصّص للمحاكاة الحتمية (`DST`).
pub fn next_splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// متعقّب ثابت أمان الانتخاب (**Election Safety**): قائد واحد على الأكثر في كل دورة (`term`).
///
/// يستخدم `BTreeMap` (وليس `HashMap`) للحفاظ على الحتمية الكاملة داخل المحاكي.
#[derive(Debug, Default)]
pub struct ElectionSafetyTracker {
    leaders_by_term: BTreeMap<u64, usize>,
}

impl ElectionSafetyTracker {
    /// أنشئ متعقّبًا فارغًا.
    pub fn new() -> Self {
        Self::default()
    }

    /// أعد معرّف القائد المسجّل للدورة `term` إن وُجد.
    pub fn leader_for(&self, term: u64) -> Option<usize> {
        self.leaders_by_term.get(&term).copied()
    }

    /// سجّل انتخاب `_node_id` قائدًا في الدورة `_term` مع فرض ثابت **Election Safety**.
    ///
    /// - إذا لم يُسجّل قائد بعد لهذه الدورة: خزّن `(_term, _node_id)` وأعد `Ok(())`.
    /// - إذا كان نفس `_node_id` مسجّلًا بالفعل لهذه الدورة: أعد `Ok(())`.
    /// - إذا وُجد قائد مختلف `existing` في نفس الدورة: أعد `Err((existing, _node_id))` (انقسام قيادة!).
    pub fn record_leader(&mut self, _term: u64, _node_id: usize) -> Result<(), (usize, usize)> {
        todo!("افرض ثابت Election Safety دون استبدال القائد المسجّل")
    }
}

/// ناخب/مرشّح Raft يطبّق قواعد انتخاب القائد الحقيقية (Figure 2 و §5.4.1) بدل التصويت العشوائي:
/// 1. **مقارنة الدورة (`term`):** رفض الطلبات ذات الدورة الأقدم (`args.term < current_term`)،
///    والتنحّي إلى `Role::Follower` مع تحديث `current_term` وتصفير `voted_for` عند رؤية دورة أعلى.
/// 2. **فحص حداثة السجل (§5.4.1):** قبول التصويت فقط إذا كان سجل المرشّح أحدث أو مساويًا
///    (`args.last_log_term > self.last_log_term || (args.last_log_term == self.last_log_term && args.last_log_index >= self.last_log_index)`).
/// 3. **صوت واحد لكل دورة:** لا يجوز التصويت لمرشّحَين مختلفَين في نفس الدورة
///    (`voted_for.is_none() || voted_for == Some(args.candidate_id)`).
/// 4. **نصاب الأغلبية الصارم (`> N / 2`):** لا يتحوّل المرشّح إلى `Role::Leader` إلا عند بلوغ
///    `votes_received.len() > cluster_size / 2`، أما التصويت المنقسم فيُبقيه `Candidate` (أو يتنحّى إلى `Follower`).
#[derive(Debug, Clone)]
pub struct ElectionVoter {
    id: NodeId,
    cluster_size: usize,
    current_term: u64,
    voted_for: Option<NodeId>,
    last_log_term: u64,
    last_log_index: u64,
    role: Role,
    votes_received: BTreeSet<NodeId>,
}

impl ElectionVoter {
    /// أنشئ عقدة ناخبة جديدة في الحالة `Role::Follower` بسجل آخره `(last_log_term, last_log_index)`.
    pub fn new(id: NodeId, cluster_size: usize, last_log_term: u64, last_log_index: u64) -> Self {
        Self {
            id,
            cluster_size,
            current_term: 0,
            voted_for: None,
            last_log_term,
            last_log_index,
            role: Role::Follower,
            votes_received: BTreeSet::new(),
        }
    }

    pub fn id(&self) -> NodeId {
        self.id
    }

    pub fn role(&self) -> Role {
        self.role
    }

    pub fn current_term(&self) -> u64 {
        self.current_term
    }

    pub fn voted_for(&self) -> Option<NodeId> {
        self.voted_for
    }

    pub fn votes_received(&self) -> usize {
        self.votes_received.len()
    }

    /// ابدأ جولة انتخاب جديدة وفق Raft Fig. 2:
    /// - ارفع `current_term` بمقدار 1، انتقل إلى `Role::Candidate`، صوّت لنفسك (`voted_for = Some(self.id)`),
    ///   وهيّئ `votes_received` لتحتوي على `self.id` فقط (وإن كان `cluster_size == 1` انتقل إلى `Role::Leader`).
    /// - أعد `RequestVoteArgs` الحامل لـ `(current_term, id, last_log_index, last_log_term)`.
    pub fn start_election(&mut self) -> RequestVoteArgs {
        let _ = (
            self.id,
            self.cluster_size,
            self.current_term,
            self.voted_for,
            self.last_log_term,
            self.last_log_index,
            self.role,
            &self.votes_received,
        );
        todo!("ارفع الدورة وانتقل إلى Candidate وصوّت لنفسك وأعد RequestVoteArgs")
    }

    /// عالج طلب `RequestVoteArgs` وفق قواعد Raft Fig. 2:
    /// - إذا كان `args.term < self.current_term`: ارفض التصويت وأعد `current_term`.
    /// - إذا كان `args.term > self.current_term`: حدّث `current_term`، صفّر `voted_for` و`votes_received`،
    ///   وتنحَّ إلى `Role::Follower`.
    /// - امنح الصوت فقط إذا تحقق شرط الصوت الواحد في الدورة (`voted_for.is_none() || voted_for == Some(args.candidate_id)`)
    ///   وشرط حداثة السجل (`last_log_term` ثم `last_log_index`).
    pub fn handle_request_vote(&mut self, _args: &RequestVoteArgs) -> RequestVoteReply {
        todo!("نفّذ قواعد RequestVote (مقارنة الدورة، حداثة السجل، وصوت واحد لكل دورة)")
    }

    /// عالج رد `RequestVoteReply` من العقدة `from`:
    /// - إذا كان `reply.term > self.current_term`: تنحَّ إلى `Role::Follower` وحدّث الدورة وصفّر `voted_for`
    ///   و`votes_received` وأعد `false`.
    /// - إذا لم تعد العقدة `Role::Candidate` أو كان `reply.term != self.current_term`: أعد `false`.
    /// - إذا كان `reply.vote_granted`: أضف `from` إلى `votes_received`.
    /// - لا تتحوّل إلى `Role::Leader` إلا عند بلوغ الأغلبية الصارمة (`votes_received.len() > cluster_size / 2`).
    pub fn handle_request_vote_reply(&mut self, _from: NodeId, _reply: &RequestVoteReply) -> bool {
        todo!("تحقّق من الدورة واجمع الأصوات ولا تترقَّ إلى Leader إلا بأغلبية صارمة > N/2")
    }
}

/// محاكاة انتخاب Raft حتمية ببذرة `_seed` عبر `_rounds` جولات لعنقود من `_nodes` عقدة باستخدام [`ElectionVoter`].
///
/// - إذا كان `_nodes < 3` أو `_rounds == 0`، أعد `Vec::new()`.
/// - أنشئ `_nodes` من [`ElectionVoter`] و[`ElectionSafetyTracker`].
/// - في كل جولة (`0.._rounds`):
///   - اختر مرشّحًا أو مرشّحَين متنافسَين حتميًا عبر `next_splitmix64(&mut rng)` (لإنتاج حالات فوز بالأغلبية
///     وحالات تصويت منقسم `Split Vote`).
///   - يبدأ كل مرشّح جولة عبر `start_election()` ويُرسل `RequestVoteArgs` إلى الأقران عبر `handle_request_vote`
///     ثم يستقبل الردود عبر `handle_request_vote_reply`.
///   - إذا بلغ مرشّح الأغلبية الصارمة (`> _nodes / 2`) وأصبح `Role::Leader`، سجّله في `ElectionSafetyTracker`
///     وأضف `(term, leader_id)` إلى الأثر (أما في حالة التصويت المنقسم فلا يُنتخَب قائد).
/// - أعد متجه `(term, leader_id)` بترتيب تصاعدي صارم للدورات.
pub fn seeded_dst_election_trace(_seed: u64, _nodes: usize, _rounds: usize) -> Vec<(u64, usize)> {
    todo!("نفّذ محاكاة انتخاب Raft الحتمية عبر ElectionVoter و ElectionSafetyTracker")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed_consensus() -> ex_guard_kit::ParsedSource {
        ex_guard_kit::ParsedSource::parse_cached_or_panic(include_str!("consensus.rs"))
    }

    fn check_seeded_dst_election_trace_guard(
        ast: &ex_guard_kit::ParsedSource,
    ) -> Result<(), String> {
        let body = ast
            .unique_fn_body("src/consensus.rs", "seeded_dst_election_trace")
            .map_err(|err| format!("seeded_dst_election_trace must exist uniquely: {err}"))?;

        if !body.contains_all_reachable_calls_in_same_loop_in_source(
            ast,
            &[
                "start_election",
                "handle_request_vote",
                "handle_request_vote_reply",
                "record_leader",
            ],
        ) {
            return Err(
                "يجب أن تُشغّل seeded_dst_election_trace دورة انتخاب Raft الكاملة \
                 (start_election و handle_request_vote و handle_request_vote_reply و record_leader) \
                 داخل حلقة المحاكاة نفسها"
                    .to_string(),
            );
        }

        if !body.contains_reachable_call_in_source(ast, "next_splitmix64") {
            return Err(
                "يجب أن تعتمد seeded_dst_election_trace على المولّد الحتمي next_splitmix64"
                    .to_string(),
            );
        }

        let uses_election_voter =
            body.contains_ident("ElectionVoter") || ast.contains_path(&["ElectionVoter", "new"]);
        if !uses_election_voter {
            return Err(
                "يجب أن تستخدم seeded_dst_election_trace النوع ElectionVoter لمحاكاة التصويت"
                    .to_string(),
            );
        }

        let uses_safety_tracker = body.contains_ident("ElectionSafetyTracker")
            || ast.contains_path(&["ElectionSafetyTracker", "new"])
            || ast.contains_path(&["ElectionSafetyTracker", "default"]);
        if !uses_safety_tracker {
            return Err(
                "يجب أن تستخدم seeded_dst_election_trace النوع ElectionSafetyTracker لفرض ثابت Election Safety"
                    .to_string(),
            );
        }

        Ok(())
    }

    fn assert_valid_election_trace(trace: &[(u64, usize)], nodes: usize) {
        let mut seen_terms = BTreeSet::new();
        let mut prev_term = 0_u64;
        for &(term, leader) in trace {
            assert!(
                term > prev_term,
                "يجب أن تكون أرقام الدورات مرتّبة تصاعديًا بصرامة ({term} <= {prev_term})"
            );
            prev_term = term;
            assert!(
                leader < nodes,
                "معرّف القائد {leader} خارج نطاق العنقود 0..{nodes}"
            );
            assert!(
                seen_terms.insert(term),
                "لا يجوز وجود قائدين في نفس الدورة {term}"
            );
        }
    }

    #[test]
    fn raft_quorum_calculates_majority_and_fault_tolerance() {
        assert_eq!(raft_quorum(0), None);
        assert_eq!(raft_quorum(1), Some((1, 0)));
        assert_eq!(raft_quorum(3), Some((2, 1)));
        assert_eq!(raft_quorum(4), Some((3, 1)));
        assert_eq!(raft_quorum(5), Some((3, 2)));
    }

    #[test]
    fn bft_quorum_requires_four_nodes_and_computes_n_minus_f() {
        assert_eq!(bft_quorum(0), None);
        assert_eq!(bft_quorum(1), None);
        assert_eq!(bft_quorum(2), None);
        assert_eq!(bft_quorum(3), None);
        assert_eq!(bft_quorum(4), Some((3, 1)));
        assert_eq!(bft_quorum(5), Some((4, 1)));
        assert_eq!(bft_quorum(6), Some((5, 1)));
        assert_eq!(bft_quorum(7), Some((5, 2)));
        assert_eq!(bft_quorum(8), Some((6, 2)));
        assert_eq!(bft_quorum(9), Some((7, 2)));
        assert_eq!(bft_quorum(10), Some((7, 3)));
    }

    #[test]
    fn election_safety_tracker_rejects_split_brain_in_same_term() {
        let mut tracker = ElectionSafetyTracker::new();
        assert_eq!(tracker.leader_for(1), None);
        assert_eq!(tracker.record_leader(1, 2), Ok(()));
        assert_eq!(tracker.leader_for(1), Some(2));
        // تسجيل نفس القائد مجددًا في نفس الدورة مقبول
        assert_eq!(tracker.record_leader(1, 2), Ok(()));
        // قائد مختلف في نفس الدورة ينتهك Election Safety
        assert_eq!(tracker.record_leader(1, 4), Err((2, 4)));
        assert_eq!(tracker.leader_for(1), Some(2));
        // دورة جديدة تسمح بقائد مختلف
        assert_eq!(tracker.record_leader(2, 4), Ok(()));
        assert_eq!(tracker.leader_for(2), Some(4));
    }

    #[test]
    fn seeded_dst_election_trace_is_deterministic_and_preserves_election_safety() {
        // 1) قاعدة مقارنة الدورة (رفض الدورة المتقادمة + التنحّي عند دورة أعلى)
        let mut voter = ElectionVoter::new(0, 5, 2, 4);
        let first_req = voter.start_election();
        assert_eq!(first_req.term, 1);
        assert_eq!(voter.role(), Role::Candidate);
        assert_eq!(voter.voted_for(), Some(0));

        // ترقية لدورة 3 عبر طلب من مرشّح أحدث سجلًا ثم اختبار رفض دورة 2 المتقادمة
        let higher_req = RequestVoteArgs {
            term: 3,
            candidate_id: 1,
            last_log_term: 2,
            last_log_index: 4,
        };
        let higher_reply = voter.handle_request_vote(&higher_req);
        assert!(
            higher_reply.vote_granted,
            "المرشّح بدورة أعلى وسجل محدّث يجب أن يحصل على الصوت"
        );
        assert_eq!(voter.current_term(), 3);
        assert_eq!(voter.role(), Role::Follower);
        assert_eq!(voter.voted_for(), Some(1));

        let stale_reply = voter.handle_request_vote(&RequestVoteArgs {
            term: 2,
            candidate_id: 2,
            last_log_term: 9,
            last_log_index: 99,
        });
        assert!(
            !stale_reply.vote_granted,
            "يجب رفض طلب التصويت ذي الدورة الأقدم (term 2 < 3)"
        );
        assert_eq!(stale_reply.term, 3);

        // 2) قاعدة الصوت الواحد لكل دورة (رفض مرشّح ثانٍ في نفس الدورة، وقبول إعادة المحاولة لنفس المرشّح)
        let second_cand_same_term = voter.handle_request_vote(&RequestVoteArgs {
            term: 3,
            candidate_id: 2,
            last_log_term: 5,
            last_log_index: 10,
        });
        assert!(
            !second_cand_same_term.vote_granted,
            "لا يجوز منح صوتين لمرشّحَين مختلفَين في نفس الدورة 3"
        );
        let idempotent_retry = voter.handle_request_vote(&higher_req);
        assert!(
            idempotent_retry.vote_granted,
            "إعادة إرسال RequestVote لنفس المرشّح في نفس الدورة تبقى مقبولة"
        );

        // 3) قاعدة حداثة السجل (§5.4.1: last_log_term أولًا ثم last_log_index)
        let stale_term_log = voter.handle_request_vote(&RequestVoteArgs {
            term: 4,
            candidate_id: 3,
            last_log_term: 1,
            last_log_index: 100,
        });
        assert!(
            !stale_term_log.vote_granted,
            "يجب رفض مرشّح ذي last_log_term أقدم (1 < 2) حتى لو كان سجله أطول"
        );
        assert_eq!(
            voter.current_term(),
            4,
            "رغم رفض الصوت بسبب السجل، يجب ترقية current_term والتنحّي عند رؤية دورة أعلى"
        );
        assert_eq!(voter.voted_for(), None);

        let shorter_same_term_log = voter.handle_request_vote(&RequestVoteArgs {
            term: 4,
            candidate_id: 3,
            last_log_term: 2,
            last_log_index: 3,
        });
        assert!(
            !shorter_same_term_log.vote_granted,
            "يجب رفض مرشّح بنفس last_log_term لكن last_log_index أقصر (3 < 4)"
        );

        let up_to_date_log = voter.handle_request_vote(&RequestVoteArgs {
            term: 4,
            candidate_id: 4,
            last_log_term: 3,
            last_log_index: 1,
        });
        assert!(
            up_to_date_log.vote_granted,
            "مرشّح ذو last_log_term أعلى (3 > 2) يُعدّ أحدث سجلًا حتى لو كان الفهرس أصغر"
        );

        // 4) قاعدة الأغلبية الصارمة (> N/2) والتصويت المنقسم (Split Vote) + التنحّي عند رد بدورة أعلى
        let mut c0 = ElectionVoter::new(0, 4, 0, 0);
        let req0 = c0.start_election();
        assert_eq!(req0.term, 1);
        assert_eq!(c0.role(), Role::Candidate);
        // في عنقود من 4 عقد، الأغلبية الصارمة = 3؛ صوتان (الذاتي + 1) لا يكفيان للقيادة
        assert!(!c0.handle_request_vote_reply(
            1,
            &RequestVoteReply {
                term: 1,
                vote_granted: true,
            }
        ));
        assert_eq!(
            c0.role(),
            Role::Candidate,
            "نصف العنقود (2 من 4) ليس أغلبية صارمة ولا يجوز التحوّل إلى Leader"
        );
        // الصوت الثالث يبلّغ الأغلبية الصارمة (3 > 2) فيتحوّل إلى Leader
        assert!(c0.handle_request_vote_reply(
            2,
            &RequestVoteReply {
                term: 1,
                vote_granted: true,
            }
        ));
        assert_eq!(c0.role(), Role::Leader);

        // رد بدورة أعلى يُجبر المرشّح على التنحّي إلى Follower
        let mut split_cand = ElectionVoter::new(1, 4, 0, 0);
        let _ = split_cand.start_election();
        assert!(!split_cand.handle_request_vote_reply(
            0,
            &RequestVoteReply {
                term: 5,
                vote_granted: false,
            }
        ));
        assert_eq!(split_cand.role(), Role::Follower);
        assert_eq!(split_cand.current_term(), 5);
        assert_eq!(split_cand.voted_for(), None);

        // 5) حارس ex-guard-kit (فحص سلبي ذاتي ضد دالة صورية + فحص فعلي على consensus.rs)
        let trivial_stub_src = r#"
            pub fn seeded_dst_election_trace(seed: u64, nodes: usize, _rounds: usize) -> Vec<(u64, usize)> {
                if nodes < 3 {
                    return Vec::new();
                }
                vec![(1, (seed % nodes as u64) as usize)]
            }
        "#;
        let stub_ast = ex_guard_kit::ParsedSource::parse_cached_or_panic(trivial_stub_src);
        assert!(
            check_seeded_dst_election_trace_guard(&stub_ast).is_err(),
            "يجب أن يرفض حارس AST دالةً صورية تتجاوز ElectionVoter و ElectionSafetyTracker"
        );

        let ast = parsed_consensus();
        check_seeded_dst_election_trace_guard(&ast)
            .expect("حارس ex-guard-kit على seeded_dst_election_trace");

        // 6) التحقق من الحتمية وثابت Election Safety والتدرّج متعدد الجولات في `seeded_dst_election_trace`
        assert!(seeded_dst_election_trace(7, 2, 10).is_empty());
        assert!(seeded_dst_election_trace(7, 5, 0).is_empty());

        let trace_3_a = seeded_dst_election_trace(2026, 3, 16);
        let trace_3_b = seeded_dst_election_trace(2026, 3, 16);
        assert_eq!(
            trace_3_a, trace_3_b,
            "نفس البذرة لعنقود 3 عقد يجب أن تنتج نفس الأثر بتًّا لبت"
        );
        assert!(
            trace_3_a.len() >= 2,
            "يجب أن يتقدّم الانتخاب عبر عدة جولات في عنقود من 3 عقد عبر 16 جولة"
        );
        assert_valid_election_trace(&trace_3_a, 3);

        let first = seeded_dst_election_trace(2026, 5, 16);
        let second = seeded_dst_election_trace(2026, 5, 16);
        assert_eq!(first, second, "نفس البذرة يجب أن تنتج نفس الأثر بتًّا لبت");
        assert!(
            first.len() >= 2,
            "يجب أن ينجح انتخاب عدة قادة عبر 16 جولة لـ 5 عقد"
        );
        assert_valid_election_trace(&first, 5);

        let short_trace = seeded_dst_election_trace(2026, 5, 2);
        let long_trace = seeded_dst_election_trace(2026, 5, 24);
        assert_valid_election_trace(&short_trace, 5);
        assert_valid_election_trace(&long_trace, 5);
        assert!(
            long_trace.len() > short_trace.len() && long_trace.len() >= 4,
            "يجب أن يتزايد طول أثر الانتخاب على نحو غير تافه مع زيادة عدد الجولات ({} مقابل {})",
            long_trace.len(),
            short_trace.len()
        );

        let distinct_traces: BTreeSet<Vec<(u64, usize)>> = (1..=8)
            .map(|seed| {
                let trace = seeded_dst_election_trace(seed, 5, 12);
                assert_valid_election_trace(&trace, 5);
                trace
            })
            .collect();
        assert!(
            distinct_traces.len() > 1,
            "البذور المختلفة يجب أن تستكشف مسارات انتخاب مختلفة"
        );
    }
}
