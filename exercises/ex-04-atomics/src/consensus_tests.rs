use super::*;

fn parsed_consensus() -> ex_guard_kit::ParsedSource {
    ex_guard_kit::ParsedSource::parse_cached_or_panic(include_str!("consensus.rs"))
}

fn check_seeded_dst_election_trace_guard(ast: &ex_guard_kit::ParsedSource) -> Result<(), String> {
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
            "يجب أن تعتمد seeded_dst_election_trace على المولّد الحتمي next_splitmix64".to_string(),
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
    let ast = parsed_consensus();
    ast.assert_non_exhaustive("src/consensus.rs", &["ElectionSafetyError"])
        .expect("حارس #[non_exhaustive] على ElectionSafetyError");

    let mut tracker = ElectionSafetyTracker::new();
    assert_eq!(tracker.leader_for(1), None);
    assert_eq!(tracker.record_leader(1, 2), Ok(()));
    assert_eq!(tracker.leader_for(1), Some(2));
    // تسجيل نفس القائد مجددًا في نفس الدورة مقبول
    assert_eq!(tracker.record_leader(1, 2), Ok(()));
    // قائد مختلف في نفس الدورة ينتهك Election Safety
    assert_eq!(
        tracker.record_leader(1, 4),
        Err(ElectionSafetyError::SplitBrain {
            existing: 2,
            conflicting: 4
        })
    );
    assert_eq!(tracker.leader_for(1), Some(2));
    // دورة جديدة تسمح بقائد مختلف
    assert_eq!(tracker.record_leader(2, 4), Ok(()));
    assert_eq!(tracker.leader_for(2), Some(4));
}

#[test]
fn election_safety_tracker_rejects_terms_past_max_terms() {
    let mut tracker = ElectionSafetyTracker::with_capacity(2);
    assert_eq!(tracker.max_terms(), 2);

    assert_eq!(tracker.record_leader(1, 0), Ok(()));
    assert_eq!(tracker.record_leader(2, 1), Ok(()));
    // إعادة تسجيل نفس القائد لدورة قائمة مسموح حتى عند الامتلاء
    assert_eq!(tracker.record_leader(2, 1), Ok(()));
    // دورة جديدة ثالثة تتجاوز السقف وتُرفض بفشل مغلق
    assert_eq!(
        tracker.record_leader(3, 2),
        Err(ElectionSafetyError::CapacityExceeded { max: 2 })
    );
    assert_eq!(tracker.leader_for(3), None);
}

fn assert_voter_term_log_and_quorum_rules() {
    // 1) قاعدة مقارنة الدورة (رفض الدورة المتقادمة + التنحّي عند دورة أعلى)
    let mut voter = ElectionVoter::new(0, 5, 2, 4);
    let first_req = voter.start_election();
    assert_eq!(first_req.term, 1);
    assert_eq!(voter.role(), Role::Candidate);
    assert_eq!(voter.voted_for(), Some(0));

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

    // 2) قاعدة الصوت الواحد لكل دورة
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

    // 3) قاعدة حداثة السجل (§5.4.1)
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

    // 4) قاعدة الأغلبية الصارمة (> N/2) والتنحّي عند رد بدورة أعلى
    let mut c0 = ElectionVoter::new(0, 4, 0, 0);
    let req0 = c0.start_election();
    assert_eq!(req0.term, 1);
    assert_eq!(c0.role(), Role::Candidate);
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
    assert!(c0.handle_request_vote_reply(
        2,
        &RequestVoteReply {
            term: 1,
            vote_granted: true,
        }
    ));
    assert_eq!(c0.role(), Role::Leader);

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
}

#[test]
fn election_voter_single_node_cluster_promotes_immediately_to_leader() {
    let mut voter = ElectionVoter::new(0, 1, 0, 0);
    assert_eq!(voter.role(), Role::Follower);
    assert_eq!(voter.current_term(), 0);
    assert_eq!(voter.voted_for(), None);
    assert_eq!(voter.votes_received(), 0);

    let req = voter.start_election();
    assert_eq!(req.term, 1);
    assert_eq!(req.candidate_id, 0);
    assert_eq!(req.last_log_index, 0);
    assert_eq!(req.last_log_term, 0);
    assert_eq!(
        voter.role(),
        Role::Leader,
        "عنقود العقدة الواحدة يجب أن يُرقّي ElectionVoter مباشرةً إلى Leader عند start_election"
    );
    assert_eq!(voter.current_term(), 1);
    assert_eq!(voter.voted_for(), Some(0));
    assert_eq!(voter.votes_received(), 1);
}

#[test]
fn seeded_dst_election_trace_is_deterministic_and_preserves_election_safety() {
    assert_voter_term_log_and_quorum_rules();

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
