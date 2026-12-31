use super::*;
use std::borrow::Cow;

fn valid_vtable_bytes(align: u64) -> [u8; 24] {
    let mut raw = [0u8; 24];
    raw[0..8].copy_from_slice(&0x0000_5555_5555_1234u64.to_le_bytes());
    raw[8..16].copy_from_slice(&32u64.to_le_bytes());
    raw[16..24].copy_from_slice(&align.to_le_bytes());
    raw
}

const TRUSTED_SLSA_KEY: [u8; 32] = [0x42u8; 32];
const TRUSTED_BUILDER: &str = "github-actions-slsa3";
const ARTIFACT_SHA256_HEX: &str = "e3b0c44298fc1c149afbf4c8996fb924";

fn sample_provenance() -> (SignedSlsaProvenance, TrustedRootPolicy) {
    let artifact_name = "edge-gw";
    let expected_sha256 = [0x11u8; 32];
    let provenance = SignedSlsaProvenance::new(
        artifact_name,
        expected_sha256,
        TRUSTED_BUILDER,
        crate::sign_slsa_attestation(
            &TRUSTED_SLSA_KEY,
            artifact_name,
            TRUSTED_BUILDER,
            &expected_sha256,
        ),
    );
    let policy = TrustedRootPolicy::new(
        TRUSTED_BUILDER,
        crate::VerifyingKey::from_bytes(TRUSTED_SLSA_KEY),
    );
    (provenance, policy)
}

#[test]
fn milestone_end_to_end_attest_admit_and_dispatch_zeroizes_secret() {
    let ast = ex_guard_kit::ParsedSource::parse(include_str!("milestone.rs"))
        .expect("milestone.rs must parse cleanly");
    ast.assert_non_exhaustive("src/milestone.rs", &["GateError"])
        .expect("حارس #[non_exhaustive] على GateError");
    assert!(
        ast.struct_all_fields_private(
            "DispatchReceipt",
            &[
                "artifact_name",
                "child_traceparent",
                "vtable_align",
                "policy_flag",
            ],
        ),
        "حارس خصوصية حقول DispatchReceipt (artifact_name, child_traceparent, vtable_align, policy_flag)"
    );

    use rl_test_utils::assert_send_sync;
    assert_send_sync::<HardenedReleaseGate<Pending>>();
    assert_send_sync::<HardenedReleaseGate<Attested>>();
    assert_send_sync::<HardenedReleaseGate<Admitted>>();
    assert_eq!(std::mem::size_of::<Pending>(), 0);

    let (att, root_policy) = sample_provenance();
    let vtable = valid_vtable_bytes(8);
    let trace = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";

    let attested = HardenedReleaseGate::new("edge-gw", ARTIFACT_SHA256_HEX)
        .attest(&att, &root_policy, &vtable, trace, "b7ad6b7169203331")
        .expect("يجب أن تنجح مرحلة الإثبات مع مدخلات سليمة");

    assert_eq!(attested.vtable_header().align, 8);
    assert_eq!(
        attested.child_traceparent(),
        "00-4bf92f3577b34da6a3ce929d0e0e4736-b7ad6b7169203331-01"
    );

    let policy = IsolationPolicy::hardened_default();
    let mut cg = CgroupV2::new(65_536, 16);
    let admitted = attested
        .admit(policy, &["read", "write", "futex"], &mut cg, 4_096, 2)
        .expect("يجب أن ينجح القبول مع سياسة عزل سليمة");
    assert_eq!((cg.mem_used_kb(), cg.pids_used()), (4_096, 2));

    assert_eq!(
        DispatchTokenVerifier::new(b"").unwrap_err(),
        GateError::UnauthorizedToken
    );
    let verifier = DispatchTokenVerifier::new(b"session-key-11").unwrap();
    assert_eq!(format!("{verifier:?}"), "DispatchTokenVerifier([REDACTED])");
    assert!(!format!("{verifier:?}").contains("session-key-11"));

    let table = [0x11, 0x22, 0x33, 0x44, 0x55];
    let mut token = *b"session-key-11";
    let receipt = admitted
        .dispatch_with_secret(&verifier, &mut token, &table, 3)
        .expect("يجب أن ينجح الإرسال عند تطابق الرمز");
    assert_eq!(
        token, [0u8; 14],
        "يجب تصفير الرمز العابر تلقائيًا بعد الإرسال"
    );
    assert_eq!(receipt.artifact_name(), "edge-gw");
    assert_eq!(
        receipt.child_traceparent(),
        "00-4bf92f3577b34da6a3ce929d0e0e4736-b7ad6b7169203331-01"
    );
    assert_eq!(receipt.vtable_align(), 8);
    assert_eq!(receipt.policy_flag(), 0x44);

    assert_eq!(
        DispatchReceipt::new("", receipt.child_traceparent(), 8, 0x44),
        Err(GateError::InvalidVtableHeader)
    );
    assert_eq!(
        DispatchReceipt::new("edge-gw", receipt.child_traceparent(), 6, 0x44),
        Err(GateError::InvalidVtableHeader)
    );
    let validated = DispatchReceipt::new("edge-gw", receipt.child_traceparent(), 8, 0x44)
        .expect("يجب أن يقبل DispatchReceipt::new مدخلات سليمة");
    assert_eq!(validated, receipt);
}

#[test]
fn milestone_attest_rejects_slsa_vtable_and_trace_violations_in_order() {
    let (att, root_policy) = sample_provenance();
    let wrong_key_policy = TrustedRootPolicy::new(
        TRUSTED_BUILDER,
        crate::VerifyingKey::from_bytes([0x99u8; 32]),
    );
    let untrusted_policy = TrustedRootPolicy::new(
        "untrusted",
        crate::VerifyingKey::from_bytes(TRUSTED_SLSA_KEY),
    );
    let good_vtable = valid_vtable_bytes(16);
    let bad_vtable = valid_vtable_bytes(6);
    let good_trace = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";

    assert_eq!(
        HardenedReleaseGate::new("edge-gw", ARTIFACT_SHA256_HEX)
            .attest(
                &att,
                &wrong_key_policy,
                &good_vtable,
                good_trace,
                "b7ad6b7169203331"
            )
            .unwrap_err(),
        GateError::Provenance(PolicyViolation::InvalidSignature)
    );
    assert_eq!(
        HardenedReleaseGate::new("wrong-svc", ARTIFACT_SHA256_HEX)
            .attest(&att, &root_policy, &bad_vtable, "bad", "bad")
            .unwrap_err(),
        GateError::Provenance(PolicyViolation::ArtifactNameMismatch {
            expected: Cow::Borrowed("wrong-svc"),
            actual: Cow::Borrowed("edge-gw"),
        })
    );
    assert_eq!(
        HardenedReleaseGate::new("edge-gw", ARTIFACT_SHA256_HEX)
            .attest(
                &att,
                &untrusted_policy,
                &good_vtable,
                good_trace,
                "b7ad6b7169203331"
            )
            .unwrap_err(),
        GateError::Provenance(PolicyViolation::UntrustedBuilder {
            expected: Cow::Borrowed("untrusted"),
            actual: Cow::Borrowed(TRUSTED_BUILDER),
        })
    );
    assert_eq!(
        HardenedReleaseGate::new("edge-gw", "0000")
            .attest(
                &att,
                &root_policy,
                &good_vtable,
                good_trace,
                "b7ad6b7169203331"
            )
            .unwrap_err(),
        GateError::Provenance(PolicyViolation::DigestMismatch)
    );
    assert_eq!(
        HardenedReleaseGate::new("edge-gw", ARTIFACT_SHA256_HEX)
            .attest(
                &att,
                &root_policy,
                &bad_vtable,
                good_trace,
                "b7ad6b7169203331"
            )
            .unwrap_err(),
        GateError::InvalidVtableHeader
    );
    assert_eq!(
        HardenedReleaseGate::new("edge-gw", ARTIFACT_SHA256_HEX)
            .attest(
                &att,
                &root_policy,
                &good_vtable,
                "invalid-header",
                "b7ad6b7169203331"
            )
            .unwrap_err(),
        GateError::InvalidTraceContext
    );
    assert_eq!(
        HardenedReleaseGate::new("edge-gw", ARTIFACT_SHA256_HEX)
            .attest(
                &att,
                &root_policy,
                &good_vtable,
                good_trace,
                "0000000000000000"
            )
            .unwrap_err(),
        GateError::InvalidTraceContext
    );
}

#[test]
fn milestone_admit_rejects_isolation_and_cgroup_failures_without_partial_mutation() {
    let (att, root_policy) = sample_provenance();
    let vtable = valid_vtable_bytes(8);
    let trace = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";

    let make_attested = || {
        HardenedReleaseGate::new("edge-gw", ARTIFACT_SHA256_HEX)
            .attest(&att, &root_policy, &vtable, trace, "b7ad6b7169203331")
            .unwrap()
    };

    let mut cg = CgroupV2::new(8_192, 4);

    let bad_policy = IsolationPolicy::hardened_default().with_read_only_rootfs(false);
    assert_eq!(
        make_attested()
            .admit(bad_policy, &["read"], &mut cg, 1_024, 1)
            .unwrap_err(),
        GateError::Isolation(PolicyViolation::WritableRootfs)
    );
    assert_eq!((cg.mem_used_kb(), cg.pids_used()), (0, 0));

    assert_eq!(
        make_attested()
            .admit(
                IsolationPolicy::hardened_default(),
                &["read", "ptrace"],
                &mut cg,
                1_024,
                1
            )
            .unwrap_err(),
        GateError::Isolation(PolicyViolation::DeniedSyscall(Cow::Borrowed("ptrace")))
    );
    assert_eq!((cg.mem_used_kb(), cg.pids_used()), (0, 0));

    assert_eq!(
        make_attested()
            .admit(
                IsolationPolicy::hardened_default(),
                &["read"],
                &mut cg,
                1_024,
                5
            )
            .unwrap_err(),
        GateError::Cgroup(CgroupError::PidsLimitExceeded)
    );
    assert_eq!((cg.mem_used_kb(), cg.pids_used()), (0, 0));
}

#[test]
fn milestone_spectre_lookup_and_rejected_token_still_zeroizes_buffer() {
    let (att, root_policy) = sample_provenance();
    let vtable = valid_vtable_bytes(8);
    let trace = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00";
    let policy = IsolationPolicy::hardened_default();
    let mut cg = CgroupV2::new(16_384, 8);

    let admitted = HardenedReleaseGate::new("edge-gw", ARTIFACT_SHA256_HEX)
        .attest(&att, &root_policy, &vtable, trace, "1122334455667788")
        .unwrap()
        .admit(policy, &["read"], &mut cg, 2_048, 1)
        .unwrap();

    let sign_bit = (isize::MAX as usize) + 1;
    let odd_table = [0xA1, 0xB2, 0xC3];
    assert_eq!(admitted.lookup_policy_flag(&[], 0), None);
    assert_eq!(admitted.lookup_policy_flag(&odd_table, 0), Some(0xA1));
    assert_eq!(admitted.lookup_policy_flag(&odd_table, 2), Some(0xC3));
    assert_eq!(admitted.lookup_policy_flag(&odd_table, 3), None);
    assert_eq!(admitted.lookup_policy_flag(&odd_table, sign_bit), None);
    assert_eq!(admitted.lookup_policy_flag(&odd_table, usize::MAX), None);

    // حتى عند رفض الرمز غير المطابق، يجب تصفير المخزن السرّي تلقائيًا قبل العودة!
    let verifier = DispatchTokenVerifier::new(b"real-token-123").unwrap();
    let mut wrong_token = *b"forged-token!!";
    assert_eq!(
        admitted.dispatch_with_secret(&verifier, &mut wrong_token, &odd_table, 1),
        Err(GateError::UnauthorizedToken)
    );
    assert_eq!(wrong_token, [0u8; 14]);

    // فهرس خارج الحدود عند نجاح الرمز يعيد policy_flag = 0 دون panic!
    let mut ok_token = *b"real-token-123";
    let receipt = admitted
        .dispatch_with_secret(&verifier, &mut ok_token, &odd_table, usize::MAX)
        .unwrap();
    assert_eq!(ok_token, [0u8; 14]);
    assert_eq!(receipt.policy_flag(), 0);
}
