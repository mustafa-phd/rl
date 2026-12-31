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
