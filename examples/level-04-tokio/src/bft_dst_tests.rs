use super::*;

const fn r(id: usize) -> ReplicaId {
    ReplicaId::new(id)
}

const fn v(view: u64) -> View {
    View::new(view)
}

const fn b(block: u64) -> BlockId {
    BlockId::new(block)
}

#[test]
fn bft_quorum_math_matches_3f_plus_1() {
    assert_eq!(bft_quorum(3), None);
    assert_eq!(bft_quorum(4), Some((3, 1)));
    assert_eq!(bft_quorum(5), Some((4, 1)));
    assert_eq!(bft_quorum(6), Some((5, 1)));
    assert_eq!(bft_quorum(7), Some((5, 2)));
    assert_eq!(bft_quorum(10), Some((7, 3)));
}

#[test]
fn honest_view_commits_through_prepare_and_commit_qcs() {
    let mut cluster =
        BftCluster::try_with_standard_quorum(4, BTreeSet::from([r(3)])).expect("valid cluster");
    let proposal = Proposal {
        view: v(1),
        block_id: b(101),
        payload: Arc::from("tx:mint:100"),
        justify_qc: None,
    };

    let outcome = cluster
        .run_honest_view(&proposal)
        .expect("honest view must succeed");
    assert!(outcome.safety_preserved);
    assert_eq!(outcome.prepare_qcs.len(), 1);
    assert_eq!(outcome.commit_qcs.len(), 1);
    assert_eq!(outcome.commit_qcs[0].block_id(), b(101));
    assert!(outcome.equivocations.is_empty());

    for id in 0..3 {
        assert_eq!(cluster.replicas()[id].committed().get(&v(1)), Some(&b(101)));
    }
}

#[test]
fn safety_holds_under_byzantine_equivocation_when_f_less_than_n_div_3() {
    // n = 4, f = 1 (< 4 / 3), quorum = 3: يستحيل تشكيل شهادتَي التزام متعارضتين
    let mut c4 =
        BftCluster::try_with_standard_quorum(4, BTreeSet::from([r(3)])).expect("valid n=4");
    let out4 = c4
        .run_equivocating_view(v(1), b(0xAA), b(0xBB), &[r(0), r(1)], &[r(2)])
        .expect("valid equivocation");
    assert!(
        out4.safety_preserved,
        "BFT safety must hold for n=4 with f=1 < n/3"
    );
    assert!(
        out4.commit_qcs.len() <= 1,
        "at most one block may commit in a view when f < n/3"
    );
    assert_eq!(out4.commit_qcs[0].block_id(), b(0xAA));
    assert!(c4.detector().flagged_byzantine().contains(&r(3)));

    // n = 7, f = 2 (< 7 / 3), quorum = 5: تقاطع أي نصابين يحتوي على عقدة صادقة واحدة على الأقل
    let mut c7 =
        BftCluster::try_with_standard_quorum(7, BTreeSet::from([r(5), r(6)])).expect("valid n=7");
    let out7 = c7
        .run_equivocating_view(v(1), b(0x11), b(0x22), &[r(0), r(1), r(2)], &[r(3), r(4)])
        .expect("valid equivocation");
    assert!(
        out7.safety_preserved,
        "BFT safety must hold for n=7 with f=2 < n/3"
    );
    assert_eq!(out7.commit_qcs.len(), 1);
    assert_eq!(out7.commit_qcs[0].block_id(), b(0x11));
    assert_eq!(
        c7.detector().flagged_byzantine(),
        &BTreeSet::from([r(5), r(6)])
    );
}

#[test]
fn safety_violated_when_byzantine_faults_reach_n_div_3() {
    // n = 4 مع f = 2 عقد بيزنطية (>= n/3) ونصاب 3: تشهد النسختان البيزنطيتان للكتلتين معًا
    // فتحصل block_a على {0, 2, 3} و block_b على {1, 2, 3} -> التزام متعارض (Split-Brain)!
    let mut c4 =
        BftCluster::try_with_standard_quorum(4, BTreeSet::from([r(2), r(3)])).expect("valid n=4");
    let out4 = c4
        .run_equivocating_view(v(1), b(0xAA), b(0xBB), &[r(0)], &[r(1)])
        .expect("valid equivocation");
    assert!(
        !out4.safety_preserved,
        "BFT safety MUST break when f=2 >= n/3 for n=4"
    );
    assert_eq!(out4.prepare_qcs.len(), 2);
    assert_eq!(out4.commit_qcs.len(), 2);
    assert_eq!(c4.replicas()[0].committed().get(&v(1)), Some(&b(0xAA)));
    assert_eq!(c4.replicas()[1].committed().get(&v(1)), Some(&b(0xBB)));
    assert_eq!(
        c4.detector().flagged_byzantine(),
        &BTreeSet::from([r(2), r(3)])
    );

    // n = 6 مع f = 2 (>= 6 / 3) ونصاب n - 2 = 4: {0, 1, 4, 5} ضد {2, 3, 4, 5}
    let mut c6 = BftCluster::try_new(6, BTreeSet::from([r(4), r(5)]), 4).expect("valid n=6");
    let out6 = c6
        .run_equivocating_view(v(2), b(0x10), b(0x20), &[r(0), r(1)], &[r(2), r(3)])
        .expect("valid equivocation");
    assert!(
        !out6.safety_preserved,
        "BFT safety MUST break when f=2 >= n/3 for n=6 with quorum=4"
    );
    assert_eq!(out6.commit_qcs.len(), 2);
}

#[test]
fn equivocation_detection_is_deterministic() {
    let run = || {
        let mut cluster =
            BftCluster::try_with_standard_quorum(4, BTreeSet::from([r(3)])).expect("valid cluster");
        cluster
            .run_equivocating_view(v(5), b(1000), b(2000), &[r(0), r(1)], &[r(2)])
            .expect("valid equivocation")
    };
    let a = run();
    let b_out = run();
    assert_eq!(a, b_out);
    assert!(!a.equivocations.is_empty());
    assert_eq!(a.equivocations[0].replica, r(3));
    assert_eq!(a.equivocations[0].first_block, b(1000));
    assert_eq!(a.equivocations[0].second_block, b(2000));
}

#[test]
fn cross_view_lock_rejects_conflicting_proposal_without_higher_justify_qc() {
    let mut cluster =
        BftCluster::try_with_standard_quorum(4, BTreeSet::from([r(3)])).expect("valid cluster");
    let v1_proposal = Proposal {
        view: v(1),
        block_id: b(0xAA),
        payload: Arc::from("tx:lock:a"),
        justify_qc: None,
    };

    let out_v1 = cluster
        .run_honest_view(&v1_proposal)
        .expect("v1 honest view must succeed");
    assert_eq!(out_v1.commit_qcs.len(), 1);
    let lock_qc_v1 = out_v1.prepare_qcs[0];
    for id in 0..3 {
        assert_eq!(cluster.replicas()[id].locked_qc(), Some(lock_qc_v1));
    }

    // مقترح متعارض في جولة أعلى بدون justify_qc يُرفض من جميع النسخ الصادقة المقفولة
    let v2_no_justify = Proposal {
        view: v(2),
        block_id: b(0xBB),
        payload: Arc::from("tx:conflict:b"),
        justify_qc: None,
    };
    let out_v2_none = cluster
        .run_honest_view(&v2_no_justify)
        .expect("v2 no-justify view must succeed");
    assert!(out_v2_none.prepare_qcs.is_empty());
    assert!(out_v2_none.commit_qcs.is_empty());

    // justify_qc قديمة بنفس جولة القفل (view == lock.view) لا تكسر القفل
    let v2_stale_justify = Proposal {
        view: v(2),
        block_id: b(0xBB),
        payload: Arc::from("tx:conflict:b"),
        justify_qc: Some(lock_qc_v1),
    };
    let out_v2_stale = cluster
        .run_honest_view(&v2_stale_justify)
        .expect("v2 stale-justify view must succeed");
    assert!(out_v2_stale.prepare_qcs.is_empty());
    assert!(out_v2_stale.commit_qcs.is_empty());

    // justify_qc من عنقود أصغر نصابًا (2 بدل 3) أو من مرحلة Commit لا تكسر القفل في جولة 3
    let smaller_quorum_qc = QuorumCertificate::try_new(
        v(2),
        Phase::Prepare,
        b(0xBB),
        SignerSet::try_from([r(0), r(1)]).unwrap(),
        2,
        4,
    )
    .expect("valid for quorum=2 cluster");
    let wrong_phase_qc = QuorumCertificate::try_new(
        v(2),
        Phase::Commit,
        b(0xBB),
        SignerSet::try_from([r(0), r(1), r(2)]).unwrap(),
        3,
        4,
    )
    .expect("valid commit QC");
    let rejected = cluster
        .run_view_sequence(&[
            Proposal {
                view: v(3),
                block_id: b(0xBB),
                payload: Arc::from("under-quorum"),
                justify_qc: Some(smaller_quorum_qc),
            },
            Proposal {
                view: v(3),
                block_id: b(0xBB),
                payload: Arc::from("wrong-phase"),
                justify_qc: Some(wrong_phase_qc),
            },
            // جولة أقدم من locked_qc.view تُرفض حتى لنفس الكتلة
            Proposal {
                view: v(0),
                block_id: b(0xAA),
                payload: Arc::from("stale-view"),
                justify_qc: None,
            },
        ])
        .expect("view sequence must succeed");
    for out in rejected {
        assert!(out.prepare_qcs.is_empty());
        assert!(out.commit_qcs.is_empty());
    }

    // حتى مع ازدواجية القائد البيزنطي في جولة 2، ترفض النسخ الصادقة المقفولة الكتلتين المتعارضتين
    let out_equiv = cluster
        .run_equivocating_view(v(2), b(0xBB), b(0xCC), &[r(0), r(1)], &[r(2)])
        .expect("valid equivocation");
    assert!(out_equiv.safety_preserved);
    assert!(out_equiv.prepare_qcs.is_empty());
    assert!(out_equiv.commit_qcs.is_empty());
}

#[test]
fn higher_view_prepare_justify_qc_unlocks_conflicting_proposal() {
    let mut cluster =
        BftCluster::try_with_standard_quorum(4, BTreeSet::from([r(3)])).expect("valid cluster");

    // جولة 1: تقفل النسخ الصادقة على الكتلة 0xAA عند view = 1
    let out_v1 = cluster
        .run_honest_view(&Proposal {
            view: v(1),
            block_id: b(0xAA),
            payload: Arc::from("tx:v1:a"),
            justify_qc: None,
        })
        .expect("v1 honest view must succeed");
    assert_eq!(out_v1.commit_qcs.len(), 1);
    assert_eq!(cluster.replicas()[0].locked_qc().unwrap().view(), v(1));

    // جولة 3: شهادة Prepare QC صالحة من جولة 2 (> locked_qc.view = 1) بنصاب 3 تفكّ القفل وفق safeNode
    let higher_prepare_qc = QuorumCertificate::try_new(
        v(2),
        Phase::Prepare,
        b(0xBB),
        SignerSet::try_from([r(1), r(2), r(3)]).unwrap(),
        3,
        4,
    )
    .expect("valid higher prepare QC");
    let out_v3 = cluster
        .run_honest_view(&Proposal {
            view: v(3),
            block_id: b(0xBB),
            payload: Arc::from("tx:v3:b"),
            justify_qc: Some(higher_prepare_qc),
        })
        .expect("v3 honest view must succeed");
    assert!(out_v3.safety_preserved);
    assert_eq!(out_v3.prepare_qcs.len(), 1);
    assert_eq!(out_v3.commit_qcs.len(), 1);
    assert_eq!(out_v3.commit_qcs[0].block_id(), b(0xBB));

    for id in 0..3 {
        let replica = &cluster.replicas()[id];
        assert_eq!(replica.committed().get(&v(3)), Some(&b(0xBB)));
        let lock = replica.locked_qc().expect("replica must stay locked");
        assert_eq!(lock.view(), v(3));
        assert_eq!(lock.block_id(), b(0xBB));
    }
}

#[test]
fn vote_commit_enforces_quorum_and_monotonic_locked_qc() {
    let mut replica =
        BftReplica::try_new(r(0), ReplicaBehavior::Honest, 3, 4).expect("valid replica");

    // شهادة Prepare من عنقود بنصاب أصغر (2 < 3) تُرفض ولا تُقفل النسخة
    let smaller_quorum_qc = QuorumCertificate::try_new(
        v(2),
        Phase::Prepare,
        b(0x10),
        SignerSet::try_from([r(0), r(1)]).unwrap(),
        2,
        4,
    )
    .expect("valid for quorum=2 cluster");
    assert_eq!(replica.vote_commit(&smaller_quorum_qc), None);
    assert_eq!(replica.locked_qc(), None);

    // شهادة من مرحلة Commit تُرفض في vote_commit
    let commit_phase_qc = QuorumCertificate::try_new(
        v(2),
        Phase::Commit,
        b(0x10),
        SignerSet::try_from([r(0), r(1), r(2)]).unwrap(),
        3,
        4,
    )
    .expect("valid commit QC");
    assert_eq!(replica.vote_commit(&commit_phase_qc), None);
    assert_eq!(replica.locked_qc(), None);

    // شهادة Prepare صالحة في الجولة 3 تُقفل النسخة عند view = 3
    let qc_v3 = QuorumCertificate::try_new(
        v(3),
        Phase::Prepare,
        b(0x33),
        SignerSet::try_from([r(0), r(1), r(2)]).unwrap(),
        3,
        4,
    )
    .expect("valid v3 prepare QC");
    let vote_v3 = replica.vote_commit(&qc_v3).expect("valid v3 prepare QC");
    assert_eq!(vote_v3.view, v(3));
    assert_eq!(vote_v3.phase, Phase::Commit);
    assert_eq!(replica.locked_qc(), Some(qc_v3));

    // شهادة Prepare صالحة من جولة أقدم (view = 1) تُرفض قبل تعديل voted_in أو locked_qc
    let older_qc_v1 = QuorumCertificate::try_new(
        v(1),
        Phase::Prepare,
        b(0x11),
        SignerSet::try_from([r(0), r(1), r(2)]).unwrap(),
        3,
        4,
    )
    .expect("valid v1 prepare QC");
    assert_eq!(replica.vote_commit(&older_qc_v1), None);
    assert!(
        !replica.voted_in.contains_key(&(v(1), Phase::Commit)),
        "stale prepare_qc must not record a Commit vote in voted_in"
    );
    assert_eq!(
        replica.locked_qc(),
        Some(qc_v3),
        "locked_qc must never downgrade to an older view"
    );

    // شهادة Prepare لكتلة مخالفة في نفس جولة القفل (view = 3) تُرفض أيضًا
    let conflicting_same_view_qc = QuorumCertificate::try_new(
        v(3),
        Phase::Prepare,
        b(0x99),
        SignerSet::try_from([r(0), r(1), r(2)]).unwrap(),
        3,
        4,
    )
    .expect("valid same-view prepare QC");
    assert_eq!(replica.vote_commit(&conflicting_same_view_qc), None);
    assert_eq!(replica.locked_qc(), Some(qc_v3));

    // شهادة Prepare صالحة في جولة أعلى (view = 4) تُقدّم locked_qc رتيبًا
    let qc_v4 = QuorumCertificate::try_new(
        v(4),
        Phase::Prepare,
        b(0x44),
        SignerSet::try_from([r(0), r(1), r(2)]).unwrap(),
        3,
        4,
    )
    .expect("valid v4 prepare QC");
    assert!(replica.vote_commit(&qc_v4).is_some());
    assert_eq!(replica.locked_qc(), Some(qc_v4));
}

#[test]
fn safe_node_rejects_proposal_whose_block_does_not_match_justify_qc() {
    let mut cluster =
        BftCluster::try_with_standard_quorum(4, BTreeSet::from([r(3)])).expect("valid cluster");

    // جولة 1: تقفل النسخ الصادقة على الكتلة 0xAA عند view = 1
    let out_v1 = cluster
        .run_honest_view(&Proposal {
            view: v(1),
            block_id: b(0xAA),
            payload: Arc::from("tx:v1:a"),
            justify_qc: None,
        })
        .expect("v1 honest view must succeed");
    assert_eq!(out_v1.commit_qcs.len(), 1);
    let lock_qc_v1 = out_v1.prepare_qcs[0];

    // هجوم خصومي: شهادة تبرير صالحة من جولة 2 للكتلة 0xCC بينما المقترح يطلب التصويت للكتلة 0xBB
    let mismatched_justify_qc = QuorumCertificate::try_new(
        v(2),
        Phase::Prepare,
        b(0xCC),
        SignerSet::try_from([r(1), r(2), r(3)]).unwrap(),
        3,
        4,
    )
    .expect("valid mismatched justify QC");
    let adversarial_proposal = Proposal {
        view: v(3),
        block_id: b(0xBB),
        payload: Arc::from("tx:adversarial:mismatched"),
        justify_qc: Some(mismatched_justify_qc),
    };

    let out_v3 = cluster
        .run_honest_view(&adversarial_proposal)
        .expect("adversarial honest view must succeed");
    assert!(
        out_v3.prepare_qcs.is_empty(),
        "replicas must reject a proposal whose block_id differs from justify_qc.block_id"
    );
    assert!(out_v3.commit_qcs.is_empty());

    for id in 0..3 {
        let replica = &cluster.replicas()[id];
        assert_eq!(replica.locked_qc(), Some(lock_qc_v1));
        assert_eq!(replica.committed().get(&v(3)), None);
    }

    // التحقق المباشر على نسخة منفردة أيضًا
    let mut replica =
        BftReplica::try_new(r(0), ReplicaBehavior::Honest, 3, 4).expect("valid replica");
    assert!(replica.vote_commit(&lock_qc_v1).is_some());
    assert_eq!(
        replica.vote_prepare(v(3), b(0xBB), Some(&mismatched_justify_qc)),
        None
    );
}

#[test]
fn quorum_certificate_try_new_and_cluster_matching_reject_invalid_signers() {
    // بناء شهادة بموقّع خارج حدود عنقود من 4 عقد يُرفض فورًا عند الإنشاء
    assert_eq!(
        QuorumCertificate::try_new(
            v(2),
            Phase::Prepare,
            b(0xBB),
            SignerSet::try_from([r(0), r(1), r(99)]).unwrap(),
            3,
            4,
        ),
        Err(BftError::SignerOutOfRange { node_count: 4 })
    );
    // بناء شهادة ناقصة النصاب يُرفض فورًا عند الإنشاء
    assert_eq!(
        QuorumCertificate::try_new(
            v(2),
            Phase::Prepare,
            b(0xBB),
            SignerSet::try_from([r(0), r(1)]).unwrap(),
            3,
            4,
        ),
        Err(BftError::InsufficientQuorum {
            actual: 2,
            required: 3,
        })
    );

    // شهادة صالحة لعنقود أكبر (100 عقدة) لا تطابق عنقودًا من 4 عقد
    let foreign_prepare_qc = QuorumCertificate::try_new(
        v(2),
        Phase::Prepare,
        b(0xBB),
        SignerSet::try_from([r(0), r(1), r(99)]).unwrap(),
        3,
        100,
    )
    .expect("valid for 100-node cluster");
    assert!(!foreign_prepare_qc.matches_cluster(Phase::Prepare, 3, 4));

    let valid_qc = QuorumCertificate::try_new(
        v(2),
        Phase::Prepare,
        b(0xBB),
        SignerSet::try_from([r(0), r(1), r(3)]).unwrap(),
        3,
        4,
    )
    .expect("valid 4-node QC");
    assert!(valid_qc.matches_cluster(Phase::Prepare, 3, 4));

    let mut replica =
        BftReplica::try_new(r(0), ReplicaBehavior::Honest, 3, 4).expect("valid replica");
    assert_eq!(replica.vote_commit(&foreign_prepare_qc), None);
    assert_eq!(replica.locked_qc(), None);

    let foreign_commit_qc = QuorumCertificate::try_new(
        v(2),
        Phase::Commit,
        b(0xBB),
        SignerSet::try_from([r(0), r(1), r(4)]).unwrap(),
        3,
        5,
    )
    .expect("valid for 5-node cluster");
    replica.observe_commit_qc(&foreign_commit_qc);
    assert!(replica.committed().is_empty());
}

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
    use rl_test_utils::assert_send_sync;
    fn assert_copy<T: Copy>() {}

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

    // 3) حقن التزام متعارض على النسخة الصادقة 0 في الجولة 1: يجب أن يكشفه `check_safety`
    //    وأن تعيد جولة `run_honest_view` اللاحقة `safety_preserved == false` (إثبات عدم التثبيت على true)
    cluster.replicas[0].observe_commit_qc(&conflicting_commit_qc);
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
