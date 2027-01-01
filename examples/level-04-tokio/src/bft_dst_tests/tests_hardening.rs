use super::*;

#[test]
fn delayed_older_view_prepare_qc_cannot_form_commit_quorum_after_higher_lock() {
    let mut cluster =
        BftCluster::try_with_standard_quorum(4, BTreeSet::from([r(3)])).expect("valid cluster");

    // شهادة Prepare صالحة من الجولة 1 تأخرت في الشبكة قبل وصولها لمرحلة Commit
    let delayed_prepare_qc_v1 = QuorumCertificate::try_new(
        v(1),
        Phase::Prepare,
        b(0x11),
        SignerSet::try_from([r(0), r(1), r(3)]).unwrap(),
        cluster.quorum_size(),
        4,
    )
    .expect("valid delayed prepare QC");
    assert!(delayed_prepare_qc_v1.matches_cluster(Phase::Prepare, cluster.quorum_size(), 4));

    // في الأثناء تقدّمت الجولة 2 وأقفلت جميع النسخ الصادقة على الكتلة 0x22
    let out_v2 = cluster
        .run_honest_view(&Proposal {
            view: v(2),
            block_id: b(0x22),
            payload: Arc::from("tx:v2:locked"),
            justify_qc: None,
        })
        .expect("v2 honest view must succeed");
    assert_eq!(out_v2.commit_qcs.len(), 1);
    let lock_qc_v2 = out_v2.prepare_qcs[0];

    // وصول شهادة Prepare المتأخرة من الجولة 1 بعد الإقفال على الجولة 2
    let mut commit_signers_v1 = SignerSet::new();
    for replica in &mut cluster.replicas {
        let id = replica.id();
        let vote = replica.vote_commit(&delayed_prepare_qc_v1);
        if replica.behavior() == ReplicaBehavior::Honest {
            assert_eq!(
                vote, None,
                "honest replica {id} locked on view 2 must refuse Commit vote for stale view 1"
            );
            assert!(
                !replica.voted_in.contains_key(&(v(1), Phase::Commit)),
                "honest replica {id} must not record a stale Commit vote"
            );
            assert_eq!(replica.locked_qc(), Some(lock_qc_v2));
        }
        if let Some(vote) = vote {
            commit_signers_v1.insert(vote.voter.get());
        }
    }

    assert!(
        commit_signers_v1.len() < cluster.quorum_size(),
        "delayed view-1 Prepare QC must not reach Commit quorum after view-2 locks (got {} signers)",
        commit_signers_v1.len()
    );
    for id in 0..3 {
        let replica = &cluster.replicas()[id];
        assert_eq!(replica.committed().get(&v(1)), None);
        assert_eq!(replica.committed().get(&v(2)), Some(&b(0x22)));
    }
}

#[test]
fn bft_value_types_implement_copy_and_send_sync() {
    use rl_test_utils::{assert_copy, assert_send_sync};

    assert_copy::<ReplicaId>();
    assert_copy::<View>();
    assert_copy::<BlockId>();
    assert_copy::<Vote>();
    assert_copy::<SignerSet>();
    assert_copy::<QuorumCertificate>();
    assert_copy::<EquivocationEvidence>();
    assert_copy::<BftError>();

    assert_send_sync::<ReplicaId>();
    assert_send_sync::<View>();
    assert_send_sync::<BlockId>();
    assert_send_sync::<Vote>();
    assert_send_sync::<SignerSet>();
    assert_send_sync::<QuorumCertificate>();
    assert_send_sync::<EquivocationEvidence>();
    assert_send_sync::<BftError>();
    assert_send_sync::<BftReplica>();
    assert_send_sync::<BftCluster>();
}

#[test]
fn signer_set_boundary_indices_and_out_of_range_guards() {
    let mut set = SignerSet::new();
    assert!(set.is_empty());
    assert_eq!(set.len(), 0);
    assert!(set.all_within(0));

    // الحدود الحرجة لقناع البتّات u128: 0 و 63 و 64 و 127
    for &idx in &[0usize, 63, 64, 127] {
        assert!(!set.contains(idx));
        assert!(set.insert(idx), "first insert of {idx} must return true");
        assert!(
            !set.insert(idx),
            "duplicate insert of {idx} must return false"
        );
        assert!(set.contains(idx));
    }
    assert!(!set.is_empty());
    assert_eq!(set.len(), 4);

    // القيم خارج النطاق (>= 128) تُرفض بأمان دون إزاحة خاطئة أو تغيير في المجموعة
    assert!(!set.insert(128));
    assert!(!set.insert(usize::MAX));
    assert!(!set.contains(128));
    assert!(!set.contains(usize::MAX));
    assert_eq!(set.len(), 4);

    // فحص all_within عند الحدود 64 و 127 و 128
    let low_half = SignerSet::try_from([r(0), r(63)]).unwrap();
    assert!(low_half.all_within(64));
    assert!(!low_half.all_within(63));

    let with_64 = SignerSet::try_from([r(0), r(63), r(64)]).unwrap();
    assert!(!with_64.all_within(64));
    assert!(with_64.all_within(65));

    assert!(!set.all_within(127));
    assert!(set.all_within(128));

    // التحقق من QuorumCertificate::try_new و matches_cluster عند الحد الأقصى 128 ورفض 127 و129
    let qc = QuorumCertificate::try_new(v(1), Phase::Prepare, b(7), set, 4, 128)
        .expect("valid 128-node QC");
    assert!(qc.matches_cluster(Phase::Prepare, 4, 128));
    assert!(!qc.matches_cluster(Phase::Prepare, 4, 127));
    assert!(!qc.matches_cluster(Phase::Prepare, 4, 129));
    assert_eq!(
        QuorumCertificate::try_new(v(1), Phase::Prepare, b(7), set, 4, 127),
        Err(BftError::SignerOutOfRange { node_count: 127 })
    );
    assert_eq!(
        QuorumCertificate::try_new(v(1), Phase::Prepare, b(7), set, 4, 129),
        Err(BftError::Config(BftConfigError::InvalidNodeCount {
            node_count: 129,
            min_nodes: 1,
            max_nodes: SignerSet::MAX_NODES,
        }))
    );
}

#[test]
fn equivocating_methods_return_typed_errors_instead_of_panicking() {
    let mut cluster =
        BftCluster::try_with_standard_quorum(4, BTreeSet::from([r(3)])).expect("valid cluster");

    let proposal_v1 = Proposal {
        view: v(1),
        block_id: b(0xAA),
        payload: Arc::from("a"),
        justify_qc: None,
    };
    let proposal_v2 = Proposal {
        view: v(2),
        block_id: b(0xBB),
        payload: Arc::from("b"),
        justify_qc: None,
    };
    assert_eq!(
        cluster.run_equivocating_proposals(&proposal_v1, &proposal_v2, &[r(0), r(1)], &[r(2)]),
        Err(BftError::MismatchedProposalViews {
            view_a: v(1),
            view_b: v(2),
        })
    );

    assert_eq!(
        cluster.run_equivocating_view(v(1), b(0xAA), b(0xAA), &[r(0), r(1)], &[r(2)]),
        Err(BftError::IdenticalEquivocationBlocks { block_id: b(0xAA) })
    );
}

#[test]
fn signer_set_try_from_rejects_out_of_range_replica_without_panicking() {
    assert_eq!(
        SignerSet::try_from([r(128)]),
        Err(SignerSetError::NodeOutOfRange {
            node: 128,
            max_nodes: SignerSet::MAX_NODES,
        })
    );
    assert_eq!(
        SignerSet::try_from([r(0), r(127), r(255)]),
        Err(SignerSetError::NodeOutOfRange {
            node: 255,
            max_nodes: SignerSet::MAX_NODES,
        })
    );
    let valid = SignerSet::try_from([r(0), r(63), r(64), r(127)]).expect("boundary indices 0..128");
    assert_eq!(valid.len(), 4);
}

#[test]
fn bft_constructors_return_typed_errors_for_invalid_configurations() {
    // BftReplica::try_new error variants
    assert_eq!(
        BftReplica::try_new(r(0), ReplicaBehavior::Honest, 1, 0).unwrap_err(),
        BftConfigError::InvalidNodeCount {
            node_count: 0,
            min_nodes: 1,
            max_nodes: SignerSet::MAX_NODES,
        }
    );
    assert_eq!(
        BftReplica::try_new(r(0), ReplicaBehavior::Honest, 86, SignerSet::MAX_NODES + 1)
            .unwrap_err(),
        BftConfigError::InvalidNodeCount {
            node_count: SignerSet::MAX_NODES + 1,
            min_nodes: 1,
            max_nodes: SignerSet::MAX_NODES,
        }
    );
    assert_eq!(
        BftReplica::try_new(r(4), ReplicaBehavior::Honest, 3, 4).unwrap_err(),
        BftConfigError::ReplicaOutOfRange {
            replica: r(4),
            node_count: 4,
        }
    );
    assert_eq!(
        BftReplica::try_new(r(0), ReplicaBehavior::Honest, 0, 4).unwrap_err(),
        BftConfigError::InvalidQuorumSize {
            quorum_size: 0,
            node_count: 4,
        }
    );
    assert_eq!(
        BftReplica::try_new(r(0), ReplicaBehavior::Honest, 5, 4).unwrap_err(),
        BftConfigError::InvalidQuorumSize {
            quorum_size: 5,
            node_count: 4,
        }
    );

    // BftCluster::try_new error variants
    assert_eq!(
        BftCluster::try_new(3, BTreeSet::new(), 3).unwrap_err(),
        BftConfigError::InvalidNodeCount {
            node_count: 3,
            min_nodes: BftCluster::MIN_NODES,
            max_nodes: SignerSet::MAX_NODES,
        }
    );
    assert_eq!(
        BftCluster::try_new(SignerSet::MAX_NODES + 1, BTreeSet::new(), 86).unwrap_err(),
        BftConfigError::InvalidNodeCount {
            node_count: SignerSet::MAX_NODES + 1,
            min_nodes: BftCluster::MIN_NODES,
            max_nodes: SignerSet::MAX_NODES,
        }
    );
    assert_eq!(
        BftCluster::try_new(4, BTreeSet::new(), 0).unwrap_err(),
        BftConfigError::InvalidQuorumSize {
            quorum_size: 0,
            node_count: 4,
        }
    );
    assert_eq!(
        BftCluster::try_new(4, BTreeSet::new(), 5).unwrap_err(),
        BftConfigError::InvalidQuorumSize {
            quorum_size: 5,
            node_count: 4,
        }
    );
    assert_eq!(
        BftCluster::try_new(4, BTreeSet::from([r(4)]), 3).unwrap_err(),
        BftConfigError::ReplicaOutOfRange {
            replica: r(4),
            node_count: 4,
        }
    );

    // BftCluster::try_with_standard_quorum error variants
    assert_eq!(
        BftCluster::try_with_standard_quorum(3, BTreeSet::new()).unwrap_err(),
        BftConfigError::InvalidNodeCount {
            node_count: 3,
            min_nodes: BftCluster::MIN_NODES,
            max_nodes: SignerSet::MAX_NODES,
        }
    );
    assert_eq!(
        BftCluster::try_with_standard_quorum(SignerSet::MAX_NODES + 1, BTreeSet::new())
            .unwrap_err(),
        BftConfigError::InvalidNodeCount {
            node_count: SignerSet::MAX_NODES + 1,
            min_nodes: BftCluster::MIN_NODES,
            max_nodes: SignerSet::MAX_NODES,
        }
    );
}

#[test]
fn run_honest_view_propagates_typed_bft_error_without_panicking() {
    let mut cluster =
        BftCluster::try_with_standard_quorum(4, BTreeSet::new()).expect("valid 4-node cluster");
    // حقن حالة داخلية مخالفة لحدود الموقّعين لاختبار تمرير خطأ QuorumCertificate::try_new عبر Result
    cluster.replicas[0].id = r(99);

    let proposal = Proposal {
        view: v(1),
        block_id: b(0x42),
        payload: Arc::from("tx:err:propagation"),
        justify_qc: None,
    };

    assert_eq!(
        cluster.run_honest_view(&proposal),
        Err(BftError::SignerOutOfRange { node_count: 4 })
    );
}

#[test]
fn honest_view_safety_check_detects_injected_conflicting_decision_and_qcs() {
    let mut cluster =
        BftCluster::try_with_standard_quorum(4, BTreeSet::from([r(3)])).expect("valid cluster");

    // 1) جولة صادقة سليمة: يجب أن يجتاز فحص الأمان الحقيقي
    let out_v1 = cluster
        .run_honest_view(&Proposal {
            view: v(1),
            block_id: b(0xAA),
            payload: Arc::from("tx:honest:v1"),
            justify_qc: None,
        })
        .expect("v1 honest view must succeed");
    assert!(
        out_v1.safety_preserved,
        "honest round with agreeing replicas must preserve safety"
    );
    assert!(cluster.check_safety(&out_v1.commit_qcs));

    // 2) تمرير شهادتَي التزام متعارضتين لنفس الجولة مباشرةً إلى `check_safety` يجب أن يعيد `false`
    let conflicting_commit_qc = QuorumCertificate::try_new(
        v(1),
        Phase::Commit,
        b(0xBB),
        SignerSet::try_from([r(0), r(1), r(3)]).unwrap(),
        3,
        4,
    )
    .expect("valid conflicting commit QC");
    assert!(
        !cluster.check_safety(&[out_v1.commit_qcs[0], conflicting_commit_qc]),
        "conflicting Commit QCs for the same view must fail check_safety"
    );

    // 3) رفض شهادة الالتزام المتعارضة على النسخة الصادقة 0 مع الحفاظ على ثبات قرار الجولة 1،
    //    ثم حقن تعارض مباشر في `committed` لإثبات أن `check_safety` و`run_honest_view` يكشفانه
    assert_eq!(
        cluster.replicas[0].observe_commit_qc(&conflicting_commit_qc),
        Err(BftError::ConflictingCommitQc {
            replica: r(0),
            view: v(1),
            existing_block: b(0xAA),
            conflicting_block: b(0xBB),
        })
    );
    assert_eq!(cluster.replicas[0].committed().get(&v(1)), Some(&b(0xAA)));

    cluster.replicas[0].committed.insert(v(1), b(0xBB));
    assert!(
        !cluster.check_safety(&[]),
        "disagreement among honest replicas on view 1 must fail check_safety"
    );

    let out_v2 = cluster
        .run_honest_view(&Proposal {
            view: v(2),
            block_id: b(0xAA),
            payload: Arc::from("tx:honest:v2"),
            justify_qc: None,
        })
        .expect("v2 honest view must succeed");
    assert!(
        !out_v2.safety_preserved,
        "run_honest_view must report safety_preserved == false once a safety violation exists across honest replicas"
    );
}

#[test]
fn inline_qcs_and_multi_view_honest_sequence_store_qcs_without_vec_churn() {
    let mut cluster = BftCluster::try_with_standard_quorum(4, BTreeSet::from([r(3)])).unwrap();
    let mut prev_prepare_qc = None;
    for view_num in 1..=8u64 {
        let proposal = Proposal {
            view: v(view_num),
            block_id: b(500),
            payload: Arc::from("tx:inline"),
            justify_qc: prev_prepare_qc,
        };
        let outcome = cluster.run_honest_view(&proposal).unwrap();
        assert!(outcome.safety_preserved);
        assert_eq!(outcome.prepare_qcs.len(), 1);
        assert_eq!(outcome.commit_qcs.len(), 1);
        assert!(outcome.equivocations.is_empty());
        assert_eq!(outcome.equivocations.capacity(), 0);
        prev_prepare_qc = outcome.prepare_qcs.first().copied();
    }

    let mut qcs = InlineQcs::new();
    assert!(qcs.is_empty());
    let qc1 = prev_prepare_qc.unwrap();
    assert!(qcs.try_push(qc1));
    assert_eq!(qcs.len(), 1);
    assert!(qcs.try_push(qc1));
    assert_eq!(qcs.len(), 2);
    assert!(!qcs.try_push(qc1));
    assert_eq!(qcs.into_iter().count(), 2);
}

#[test]
fn equivocation_detector_enforces_capacity_ceilings_and_view_pruning() {
    assert_eq!(
        EquivocationDetector::try_new(0, 4).unwrap_err(),
        BftConfigError::InvalidDetectorLimit {
            field: "max_seen_votes",
        }
    );
    assert_eq!(
        EquivocationDetector::try_new(4, 0).unwrap_err(),
        BftConfigError::InvalidDetectorLimit {
            field: "max_evidences",
        }
    );

    let mut detector = EquivocationDetector::try_new(2, 1).expect("valid limits");
    let vote_v1 = Vote {
        view: v(1),
        phase: Phase::Prepare,
        block_id: b(10),
        voter: r(0),
    };
    let vote_v2 = Vote {
        view: v(2),
        phase: Phase::Prepare,
        block_id: b(20),
        voter: r(1),
    };
    let vote_v3 = Vote {
        view: v(3),
        phase: Phase::Prepare,
        block_id: b(30),
        voter: r(2),
    };
    assert_eq!(detector.observe(&vote_v1), Ok(None));
    assert_eq!(detector.observe(&vote_v2), Ok(None));
    assert_eq!(detector.seen_votes_len(), 2);

    // Duplicate identical vote does not consume extra capacity
    assert_eq!(detector.observe(&vote_v1), Ok(None));
    assert_eq!(detector.seen_votes_len(), 2);

    // Distinct new vote beyond max_seen_votes fails closed without growing map
    assert_eq!(
        detector.observe(&vote_v3),
        Err(BftError::DetectorSeenVotesFull { limit: 2 })
    );
    assert_eq!(detector.seen_votes_len(), 2);

    // First equivocation succeeds within max_evidences = 1; second fails closed
    let equiv_v1 = Vote {
        block_id: b(11),
        ..vote_v1
    };
    assert!(detector.observe(&equiv_v1).unwrap().is_some());
    assert_eq!(detector.evidences().len(), 1);
    assert!(detector.flagged_byzantine().contains(&r(0)));

    let equiv_v2 = Vote {
        block_id: b(21),
        ..vote_v2
    };
    assert_eq!(
        detector.observe(&equiv_v2),
        Err(BftError::DetectorEvidencesFull { limit: 1 })
    );
    assert_eq!(detector.evidences().len(), 1);
    assert!(!detector.flagged_byzantine().contains(&r(1)));

    // Pruning strictly older than view 2 removes view 1, preserves view 2, and frees capacity
    assert_eq!(detector.prune_before_view(v(2)), 1);
    assert_eq!(detector.seen_votes_len(), 1);
    assert_eq!(detector.observe(&vote_v3), Ok(None));
    assert_eq!(detector.seen_votes_len(), 2);
}

#[test]
fn equivocation_detector_bounds_flagged_byzantine_and_cluster_wires_limits() {
    let mut detector =
        EquivocationDetector::try_new(SignerSet::MAX_NODES + 4, SignerSet::MAX_NODES + 4)
            .expect("valid limits");
    for raw in 0..SignerSet::MAX_NODES {
        let first = Vote {
            view: v(1),
            phase: Phase::Prepare,
            block_id: b(1),
            voter: r(raw),
        };
        let second = Vote {
            block_id: b(2),
            ..first
        };
        assert_eq!(detector.observe(&first), Ok(None));
        assert!(detector.observe(&second).unwrap().is_some());
    }
    assert_eq!(detector.flagged_byzantine().len(), SignerSet::MAX_NODES);

    // One more distinct Byzantine replica beyond SignerSet::MAX_NODES must fail closed
    let overflow_first = Vote {
        view: v(1),
        phase: Phase::Prepare,
        block_id: b(1),
        voter: r(SignerSet::MAX_NODES),
    };
    let overflow_second = Vote {
        block_id: b(2),
        ..overflow_first
    };
    assert_eq!(detector.observe(&overflow_first), Ok(None));
    assert_eq!(
        detector.observe(&overflow_second),
        Err(BftError::DetectorFlaggedFull {
            limit: SignerSet::MAX_NODES,
        })
    );
    assert_eq!(detector.flagged_byzantine().len(), SignerSet::MAX_NODES);

    // BftCluster::try_new_with_detector_limits propagates detector overflow and supports pruning
    let mut cluster = BftCluster::try_new_with_detector_limits(4, BTreeSet::from([r(3)]), 3, 6, 1)
        .expect("valid bounded cluster");
    assert_eq!(cluster.detector().max_seen_votes(), 6);
    assert_eq!(cluster.detector().max_evidences(), 1);
    let out_v1 = cluster
        .run_honest_view(&Proposal {
            view: v(1),
            block_id: b(100),
            payload: Arc::from("tx:v1"),
            justify_qc: None,
        })
        .expect("v1 uses 6 votes (3 prepare + 3 commit)");
    assert_eq!(out_v1.commit_qcs.len(), 1);

    // Next view fails closed before pruning because seen_votes is at ceiling (6)
    let p2 = Proposal {
        view: v(2),
        block_id: b(100),
        payload: Arc::from("tx:v2"),
        justify_qc: Some(out_v1.prepare_qcs[0]),
    };
    assert_eq!(
        cluster.run_honest_view(&p2),
        Err(BftError::DetectorSeenVotesFull { limit: 6 })
    );

    // After pruning view < 2, view 2 succeeds
    assert_eq!(cluster.prune_detector_before_view(v(2)), 6);
    let out_v2 = cluster
        .run_honest_view(&p2)
        .expect("v2 succeeds after prune");
    assert_eq!(out_v2.commit_qcs.len(), 1);
}

#[test]
fn equivocation_detector_prune_before_view_scales_via_split_off() {
    let mut detector = EquivocationDetector::try_new(16_384, 16).expect("valid limits");
    let vote = |view, voter, block| Vote {
        view: v(view),
        phase: Phase::Prepare,
        block_id: b(block),
        voter: r(voter),
    };
    for view in (1..=10u64).chain(100..1_100u64) {
        for voter in 0..10usize {
            assert_eq!(detector.observe(&vote(view, voter, view)), Ok(None));
        }
    }
    assert_eq!(detector.seen_votes_len(), 10_100);
    let t0 = std::time::Instant::now();
    assert_eq!(detector.prune_before_view(v(50)), 100);
    for _ in 0..1_000 {
        assert_eq!(detector.prune_before_view(v(50)), 0);
    }
    let elapsed = t0.elapsed();
    eprintln!("BFT_PRUNE_SPLIT_OFF_TIMING: prune_1k_over_10k_surviving={elapsed:?}");
    assert!(elapsed.as_millis() < 500);
    assert_eq!(detector.seen_votes_len(), 10_000);
    assert!(detector.observe(&vote(500, 3, 9_999)).unwrap().is_some());
    assert_eq!(detector.observe(&vote(1, 0, 9_999)), Ok(None));
}
