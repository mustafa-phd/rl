use super::*;

#[test]
fn cgroup_v2_enforces_limits_prevents_overflow_and_rolls_back_atomically() {
    let mut cg = CgroupV2::new(65_536, 16);
    assert_eq!((cg.mem_max_kb(), cg.pids_max()), (65_536, 16));

    assert_eq!(cg.try_admit(8_192, 4), Ok(()));
    assert_eq!((cg.mem_used_kb(), cg.pids_used()), (8_192, 4));

    // تجاوز سقف الذاكرة: يُرفض دون تغيير أي عدّاد
    assert_eq!(
        cg.try_admit(60_000, 1),
        Err(CgroupError::MemoryLimitExceeded)
    );
    assert_eq!((cg.mem_used_kb(), cg.pids_used()), (8_192, 4));

    // فيضان u64 في الذاكرة: يُرفض بأمان
    assert_eq!(
        cg.try_admit(u64::MAX, 0),
        Err(CgroupError::MemoryLimitExceeded)
    );
    assert_eq!(
        cg.try_admit(u64::MAX - 8_191, 0),
        Err(CgroupError::MemoryLimitExceeded)
    );

    // تراجع ذرّي: الذاكرة صالحة (1024) لكن pids تتجاوز السقف أو تفيض -> لا تتغير الذاكرة!
    assert_eq!(cg.try_admit(1_024, 13), Err(CgroupError::PidsLimitExceeded));
    assert_eq!((cg.mem_used_kb(), cg.pids_used()), (8_192, 4));
    assert_eq!(
        cg.try_admit(1_024, u32::MAX),
        Err(CgroupError::PidsLimitExceeded)
    );
    assert_eq!((cg.mem_used_kb(), cg.pids_used()), (8_192, 4));

    // الوصول الدقيق إلى الحدّين الأقصيين ينجح، والحجز الصفري ينجح حتى عند الامتلاء
    assert_eq!(cg.try_admit(65_536 - 8_192, 12), Ok(()));
    assert_eq!((cg.mem_used_kb(), cg.pids_used()), (65_536, 16));
    assert_eq!(cg.try_admit(0, 0), Ok(()));
    assert_eq!(cg.try_admit(1, 1), Err(CgroupError::MemoryLimitExceeded));
}

#[test]
fn isolation_policy_validates_baseline_and_seccomp_allowlist() {
    use rl_test_utils::assert_send_sync;
    assert_send_sync::<IsolationPolicy<Unvalidated>>();
    assert_send_sync::<IsolationPolicy<Validated>>();
    assert_eq!(std::mem::size_of::<Unvalidated>(), 0);
    assert_eq!(std::mem::size_of::<Validated>(), 0);

    let unvalidated = IsolationPolicy::hardened_default();
    assert!(
        unvalidated
            .allowed_syscalls()
            .iter()
            .all(|s| matches!(s, Cow::Borrowed(_)))
    );

    let policy = unvalidated
        .validate_baseline()
        .expect("يجب أن تجتاز السياسة الافتراضية المحصّنة فحص خط الأساس");
    assert_eq!(policy.check_syscall("read"), Ok(()));
    assert_eq!(policy.check_syscall("exit_group"), Ok(()));
    assert_eq!(
        policy.check_syscall("ptrace"),
        Err(PolicyViolation::DeniedSyscall(Cow::Borrowed("ptrace")))
    );
    assert_eq!(
        policy.check_syscall("io_uring_setup"),
        Err(PolicyViolation::DeniedSyscall(Cow::Borrowed(
            "io_uring_setup"
        )))
    );

    let no_caps = IsolationPolicy::hardened_default().with_drop_all_caps(false);
    assert_eq!(
        no_caps.validate_baseline(),
        Err(PolicyViolation::CapabilitiesNotDropped)
    );

    let writable = IsolationPolicy::hardened_default().with_read_only_rootfs(false);
    assert_eq!(
        writable.validate_baseline(),
        Err(PolicyViolation::WritableRootfs)
    );

    let unbounded_mem = IsolationPolicy::hardened_default().with_memory_limit_bytes(0);
    assert_eq!(
        unbounded_mem.validate_baseline(),
        Err(PolicyViolation::UnboundedMemory)
    );

    let unbounded_pids = IsolationPolicy::hardened_default().with_pids_limit(0);
    assert_eq!(
        unbounded_pids.validate_baseline(),
        Err(PolicyViolation::UnboundedPids)
    );

    let empty_seccomp = IsolationPolicy::hardened_default().with_allowed_syscalls(BTreeSet::new());
    assert_eq!(
        empty_seccomp.validate_baseline(),
        Err(PolicyViolation::EmptySyscallAllowlist)
    );

    // رفض أسماء استدعاءات النظام المشوّهة أو الفارغة أو غير المتوافقة مع [a-z_][a-z0-9_]*
    for bad_name in [
        "",
        "read\0",
        "read\n",
        "READ",
        "../read",
        "0read",
        "read-file",
        "rèad",
    ] {
        let mut set = BTreeSet::new();
        set.insert(Cow::Borrowed(bad_name));
        let policy = IsolationPolicy::hardened_default().with_allowed_syscalls(set);
        assert_eq!(
            policy.validate_baseline(),
            Err(PolicyViolation::InvalidSyscallName(Cow::Borrowed(bad_name)))
        );
    }

    let overlong = "a".repeat(MAX_SYSCALL_NAME_LEN + 1);
    let mut overlong_set = BTreeSet::new();
    overlong_set.insert(Cow::Owned("a".repeat(MAX_SYSCALL_NAME_LEN + 1)));
    assert_eq!(
        IsolationPolicy::hardened_default()
            .with_allowed_syscalls(overlong_set)
            .validate_baseline(),
        Err(PolicyViolation::InvalidSyscallName(Cow::Owned(overlong)))
    );

    let oversized_set: BTreeSet<Cow<'static, str>> = (0..=MAX_ALLOWED_SYSCALLS)
        .map(|i| Cow::Owned(format!("sys_{i}")))
        .collect();
    assert_eq!(
        IsolationPolicy::hardened_default()
            .with_allowed_syscalls(oversized_set)
            .validate_baseline(),
        Err(PolicyViolation::SyscallAllowlistTooLarge {
            actual: MAX_ALLOWED_SYSCALLS + 1,
            max: MAX_ALLOWED_SYSCALLS,
        })
    );

    // الحدّ الدقيق (MAX_ALLOWED_SYSCALLS عنصرًا واسم بطول MAX_SYSCALL_NAME_LEN) يُقبل
    let max_len_name = "a".repeat(MAX_SYSCALL_NAME_LEN);
    let mut exact_set: BTreeSet<Cow<'static, str>> = (0..(MAX_ALLOWED_SYSCALLS - 1))
        .map(|i| Cow::Owned(format!("sys_{i}")))
        .collect();
    exact_set.insert(Cow::Owned("a".repeat(MAX_SYSCALL_NAME_LEN)));
    let exact_validated = IsolationPolicy::hardened_default()
        .with_allowed_syscalls(exact_set)
        .validate_baseline()
        .expect("يجب قبول القائمة عند الحد الأقصى الصالح تمامًا");
    assert_eq!(exact_validated.check_syscall(&max_len_name), Ok(()));
}

#[test]
fn slsa_artifact_typestate_verifies_signature_builder_and_digest_before_deploy() {
    let ast = ex_guard_kit::ParsedSource::parse(include_str!("provenance.rs"))
        .expect("provenance.rs must parse cleanly");
    ast.assert_newtype_private("src/provenance.rs", "VerifyingKey")
        .expect("حارس خصوصية الحقل الداخلي على VerifyingKey");

    use rl_test_utils::assert_send_sync;
    assert_send_sync::<Artifact<Unverified>>();
    assert_send_sync::<Artifact<ProvenanceVerified>>();

    let trusted_key = [0x42u8; 32];
    let attacker_key = [0x99u8; 32];
    let policy = TrustedRootPolicy::new(
        "github-actions-slsa3",
        VerifyingKey::from_bytes(trusted_key),
    );
    let payload = b"\x7fELF-edge-gw-v1";
    let expected_digest = *secret_primitives::hmac_framing::compute_hs256_mac_framed(
        &[0u8; 32],
        SLSA_HMAC_DOMAIN,
        &[payload.as_slice()],
    )
    .as_bytes();
    let wrong_digest = [0x11u8; 32];

    let make_signed = |name: &str, builder: &str, digest: [u8; 32], key: &[u8; 32]| {
        SignedSlsaProvenance::new(
            name,
            digest,
            builder,
            sign_slsa_attestation(key, name, builder, &digest),
        )
    };

    let signed = make_signed(
        "edge-gw",
        "github-actions-slsa3",
        expected_digest,
        &trusted_key,
    );

    // 1. رفض ثنائي مزوّر بمفتاح مهاجم أو توقيع معدَّل حتى لو تطابقت كل السلاسل!
    let forged_backdoor = make_signed(
        "backdoor",
        "github-actions-slsa3",
        wrong_digest,
        &attacker_key,
    );
    let backdoor = Artifact::new("backdoor", b"backdoor-bytes".to_vec());
    assert_eq!(
        backdoor.verify(&forged_backdoor, &policy).unwrap_err(),
        PolicyViolation::InvalidSignature
    );

    let mut tampered_mac = *signed.signature_mac();
    tampered_mac[0] ^= 0x01;
    let tampered = SignedSlsaProvenance::new(
        signed.artifact_name(),
        *signed.expected_sha256(),
        signed.builder_id(),
        tampered_mac,
    );
    assert_eq!(
        Artifact::new("edge-gw", payload.to_vec())
            .verify(&tampered, &policy)
            .unwrap_err(),
        PolicyViolation::InvalidSignature
    );

    // 2. التحقق بالترتيب بعد نجاح التوقيع: الاسم -> الباني الموثوق -> البصمة
    let wrong_name = Artifact::new("other-service", payload.to_vec());
    assert_eq!(
        wrong_name.verify(&signed, &policy).unwrap_err(),
        PolicyViolation::ArtifactNameMismatch {
            expected: Cow::Borrowed("other-service"),
            actual: Cow::Borrowed("edge-gw"),
        }
    );

    let other_policy =
        TrustedRootPolicy::new("other-trusted-ci", VerifyingKey::from_bytes(trusted_key));
    let bad_builder = Artifact::new("edge-gw", payload.to_vec());
    assert_eq!(
        bad_builder.verify(&signed, &other_policy).unwrap_err(),
        PolicyViolation::UntrustedBuilder {
            expected: Cow::Borrowed("other-trusted-ci"),
            actual: Cow::Borrowed("github-actions-slsa3"),
        }
    );

    let bad_digest_signed = make_signed(
        "edge-gw",
        "github-actions-slsa3",
        wrong_digest,
        &trusted_key,
    );
    let bad_digest = Artifact::new("edge-gw", payload.to_vec());
    assert_eq!(
        bad_digest.verify(&bad_digest_signed, &policy).unwrap_err(),
        PolicyViolation::DigestMismatch
    );

    let raw = Artifact::new("edge-gw", payload.to_vec());
    let verified = raw
        .verify(&signed, &policy)
        .expect("يجب أن ينجح التحقق عند صحة التوقيع وتطابق الاسم والباني والبصمة");
    assert_eq!(verified.sha256_digest(), &expected_digest);
    assert_eq!(deploy_verified(&verified), "edge-gw");
}

#[test]
fn traceparent_parses_w3c_header_and_propagates_child_span() {
    use rl_test_utils::assert_copy;
    assert_copy::<TraceContext>();
    assert_copy::<TraceparentHeader>();

    let valid = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    let ctx = parse_traceparent(valid).expect("ترويسة W3C صالحة");
    let copied = ctx;
    assert_eq!(copied, ctx);
    assert_eq!(ctx.trace_id(), "4bf92f3577b34da6a3ce929d0e0e4736");
    assert_eq!(ctx.parent_id(), "00f067aa0ba902b7");
    assert_eq!(ctx.flags(), "01");

    // نشر المقطع الفرعي يحافظ على trace_id و flags ويحدّث parent_id على المكدّس بصفر تخصيص
    let child = ctx
        .child_traceparent("b7ad6b7169203331")
        .expect("مقطع فرعي صالح");
    let copied_child = child;
    assert_eq!(copied_child, child);
    let expected_child = "00-4bf92f3577b34da6a3ce929d0e0e4736-b7ad6b7169203331-01";
    assert_eq!(child, expected_child);
    assert_eq!(child.as_str(), expected_child);
    assert_eq!(child.as_ref(), expected_child);
    assert_eq!(&*child, expected_child);
    assert_eq!(
        ctx.child_traceparent("b7ad6b7169203331").as_deref(),
        Some(expected_child)
    );

    // ترويسة غير مأخوذة كعينة (flags = "00") صالحة وتُحافظ على "00" عند النشر
    let unsampled = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00";
    let unsampled_ctx = parse_traceparent(unsampled).expect("ترويسة W3C غير مأخوذة كعينة صالحة");
    assert_eq!(unsampled_ctx.flags(), "00");
    assert_eq!(
        unsampled_ctx
            .child_traceparent("b7ad6b7169203331")
            .as_deref(),
        Some("00-4bf92f3577b34da6a3ce929d0e0e4736-b7ad6b7169203331-00")
    );

    // رفض معرّف مقطع فرعي صفري أو بأحرف كبيرة أو غير ست عشرية أو بطول خاطئ
    assert_eq!(ctx.child_traceparent("0000000000000000"), None);
    assert_eq!(ctx.child_traceparent("B7AD6B7169203331"), None);
    assert_eq!(ctx.child_traceparent("b7ad6b716920333g"), None);
    assert_eq!(ctx.child_traceparent("short"), None);

    // حالات مرفوضة وفق W3C Trace Context Level 1
    assert_eq!(parse_traceparent(""), None);
    assert_eq!(
        parse_traceparent(" 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"),
        None
    );
    assert_eq!(
        parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01 "),
        None
    );
    assert_eq!(
        parse_traceparent("01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"),
        None
    );
    assert_eq!(
        parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7"),
        None
    );
    assert_eq!(
        parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-extra"),
        None
    );
    assert_eq!(
        parse_traceparent("00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01"),
        None
    );
    assert_eq!(
        parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00F067AA0BA902B7-01"),
        None
    );
    assert_eq!(
        parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e473z-00f067aa0ba902b7-01"),
        None
    );
    assert_eq!(
        parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-0F"),
        None
    );
    assert_eq!(
        parse_traceparent("00-00000000000000000000000000000000-00f067aa0ba902b7-01"),
        None
    );
    assert_eq!(
        parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01"),
        None
    );
    assert_eq!(
        parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01\n"),
        None
    );
    assert_eq!(
        parse_traceparent("ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"),
        None
    );
}
