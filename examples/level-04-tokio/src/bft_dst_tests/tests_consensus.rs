use super::*;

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
    assert_eq!(replica.observe_commit_qc(&foreign_commit_qc), Ok(false));
    assert!(replica.committed().is_empty());
    assert_observe_commit_qc_preserves_first_commit_and_handles_idempotent_and_invalid_qcs();
}

fn assert_observe_commit_qc_preserves_first_commit_and_handles_idempotent_and_invalid_qcs() {
    let mut replica =
        BftReplica::try_new(r(0), ReplicaBehavior::Honest, 3, 4).expect("valid replica");

    let commit_a = QuorumCertificate::try_new(
        v(1),
        Phase::Commit,
        b(0xAA),
        SignerSet::try_from([r(0), r(1), r(2)]).unwrap(),
        3,
        4,
    )
    .expect("valid commit QC for block A");
    assert_eq!(replica.observe_commit_qc(&commit_a), Ok(true));
    assert_eq!(replica.committed().get(&v(1)), Some(&b(0xAA)));

    // إعادة استلام شهادة صالحة لنفس (view, block_id) عملية متكافئة (idempotent) تعيد Ok(false)
    let commit_a_alt_signers = QuorumCertificate::try_new(
        v(1),
        Phase::Commit,
        b(0xAA),
        SignerSet::try_from([r(0), r(2), r(3)]).unwrap(),
        3,
        4,
    )
    .expect("valid duplicate commit QC for block A");
    assert_eq!(replica.observe_commit_qc(&commit_a_alt_signers), Ok(false));
    assert_eq!(replica.committed().get(&v(1)), Some(&b(0xAA)));

    // شهادة Commit صالحة لكتلة مخالفة في نفس الجولة تُرفض بـ ConflictingCommitQc دون استبدال القرار الأول
    let commit_b = QuorumCertificate::try_new(
        v(1),
        Phase::Commit,
        b(0xBB),
        SignerSet::try_from([r(0), r(1), r(3)]).unwrap(),
        3,
        4,
    )
    .expect("valid conflicting commit QC for block B");
    assert_eq!(
        replica.observe_commit_qc(&commit_b),
        Err(BftError::ConflictingCommitQc {
            replica: r(0),
            view: v(1),
            existing_block: b(0xAA),
            conflicting_block: b(0xBB),
        })
    );
    assert_eq!(replica.committed().get(&v(1)), Some(&b(0xAA)));

    // الشهادات غير الصالحة (مرحلة Prepare أو نصاب ناقص أو موقّع أجنبي) تعيد Ok(false) دون تغيير الحالة
    let wrong_phase = QuorumCertificate::try_new(
        v(1),
        Phase::Prepare,
        b(0xCC),
        SignerSet::try_from([r(0), r(1), r(2)]).unwrap(),
        3,
        4,
    )
    .expect("valid prepare QC");
    let under_quorum = QuorumCertificate::try_new(
        v(1),
        Phase::Commit,
        b(0xCC),
        SignerSet::try_from([r(0), r(1)]).unwrap(),
        2,
        4,
    )
    .expect("valid for quorum=2 cluster");
    let foreign_signer = QuorumCertificate::try_new(
        v(1),
        Phase::Commit,
        b(0xCC),
        SignerSet::try_from([r(0), r(1), r(4)]).unwrap(),
        3,
        5,
    )
    .expect("valid for 5-node cluster");
    for invalid_qc in [&wrong_phase, &under_quorum, &foreign_signer] {
        assert_eq!(replica.observe_commit_qc(invalid_qc), Ok(false));
    }
    assert_eq!(replica.committed().get(&v(1)), Some(&b(0xAA)));
}

#[test]
fn vote_prepare_unconditionally_validates_justify_qc() {
    let [q3, ex] = [[0, 1, 2], [0, 1, 4]].map(|a| SignerSet::try_from(a.map(r)).unwrap());
    let q2 = SignerSet::try_from([r(0), r(1)]).unwrap();
    let m = |w, p, k, s, q, n| QuorumCertificate::try_new(v(w), p, b(k), s, q, n).unwrap();
    for (locked, p) in [(false, Phase::Prepare), (true, Phase::Prepare)] {
        let mut x = BftReplica::try_new(r(0), ReplicaBehavior::Honest, 3, 4).unwrap();
        assert!(!locked || x.vote_commit(&m(1, p, 1, q3, 3, 4)).is_some());
        let mut f = |qc| x.vote_prepare(v(3), b(1), Some(&qc)).is_none();
        assert!(f(m(2, p, 2, q3, 3, 4)) && f(m(3, p, 1, q3, 3, 4)) && f(m(4, p, 1, q3, 3, 4)));
        assert!(f(m(2, p, 1, q2, 2, 4)) && f(m(2, p, 1, ex, 3, 5)));
        assert!(f(m(2, Phase::Commit, 1, q3, 3, 4)) && !f(m(2, p, 1, q3, 3, 4)));
    }
}
