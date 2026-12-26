use std::borrow::Cow;
use std::collections::BTreeSet;

use ed25519_dalek::SigningKey;
use level_11_security::noise_transport::establish_xx_session_pair;
use level_11_security::policy::provenance::verify_artifact_provenance_digest;
use level_11_security::policy::{
    Artifact, IsolationPolicy, MAX_ALLOWED_SYSCALLS, MAX_PROVENANCE_FIELD_LEN,
    MAX_PROVENANCE_PAYLOAD_BYTES, MAX_SBOM_COMPONENTS, MAX_SYSCALL_NAME_LEN, PolicyViolation,
    SbomComponent, SignedSlsaProvenance, SlsaProvenance, TrustedRootPolicy, compute_sha256_hex,
    verify_artifact_provenance,
};
use level_11_security::telemetry::parse_traceparent;
use rl_alloc_counter::{AllocDelta, CountingAllocator};

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator::new();

fn assert_telemetry_zero_allocs() {
    let valid_header = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    let invalid_header = "00-00000000000000000000000000000000-00f067aa0ba902b7-01";

    let ctx = ALLOC
        .assert_zero_allocs("parse_traceparent(valid)", || {
            parse_traceparent(valid_header)
        })
        .expect("valid W3C traceparent must parse");
    assert_eq!(ctx.trace_id(), "4bf92f3577b34da6a3ce929d0e0e4736");
    assert_eq!(ctx.parent_id(), "00f067aa0ba902b7");
    assert_eq!(ctx.flags(), "01");

    let rejected = ALLOC.assert_zero_allocs("parse_traceparent(invalid)", || {
        parse_traceparent(invalid_header)
    });
    assert_eq!(rejected, None);

    let child = ALLOC
        .assert_zero_allocs("TraceContext::child_traceparent", || {
            ctx.child_traceparent("b7ad6b7169203331")
        })
        .expect("valid child span id must format");
    assert_eq!(
        child,
        "00-4bf92f3577b34da6a3ce929d0e0e4736-b7ad6b7169203331-01"
    );
}

fn sample_provenance(binary: &[u8]) -> (SigningKey, TrustedRootPolicy, SlsaProvenance) {
    let expected_sha = compute_sha256_hex(binary);
    let signing_key = SigningKey::from_bytes(&[0x42u8; 32]);
    let root_policy = TrustedRootPolicy::new(
        "https://github.com/actions/runner",
        signing_key.verifying_key(),
    );
    let prov = SlsaProvenance {
        artifact_name: "edge-gateway".into(),
        expected_sha256_hex: expected_sha.clone(),
        builder_id: "https://github.com/actions/runner".into(),
        sbom: vec![SbomComponent {
            name: "snow".into(),
            version: "0.9".into(),
            sha256_hex: expected_sha,
        }],
    };
    (signing_key, root_policy, prov)
}

fn assert_provenance_verify_zero_allocs(
    binary: &[u8],
    signing_key: &SigningKey,
    root_policy: &TrustedRootPolicy,
    prov: &mut SlsaProvenance,
) -> SignedSlsaProvenance {
    let (signed, _canonical) = ALLOC.assert_allocs_eq(
        "SignedSlsaProvenance::sign vs canonical_payload_bytes",
        || SignedSlsaProvenance::sign(prov, signing_key),
        || SignedSlsaProvenance::canonical_payload_bytes(prov),
    );

    prov.expected_sha256_hex.make_ascii_uppercase();
    let upper_signed = SignedSlsaProvenance::sign(prov, signing_key);
    prov.expected_sha256_hex.make_ascii_lowercase();

    let res = ALLOC.assert_zero_allocs("verify_artifact_provenance(lowercase)", || {
        verify_artifact_provenance(binary, &signed, root_policy)
    });
    assert_eq!(res, Ok(()));

    let upper_res = ALLOC.assert_zero_allocs("verify_artifact_provenance(uppercase)", || {
        verify_artifact_provenance(binary, &upper_signed, root_policy)
    });
    assert_eq!(upper_res, Ok(()));

    let mismatch_res = ALLOC.assert_zero_allocs("verify_artifact_provenance(mismatch)", || {
        verify_artifact_provenance(b"tampered", &signed, root_policy)
    });
    assert_eq!(mismatch_res, Err(PolicyViolation::DigestMismatch));

    let orig_name = std::mem::replace(&mut prov.sbom[0].name, "   ".into());
    let bad_sbom_name_signed = SignedSlsaProvenance::sign(prov, signing_key);
    prov.sbom[0].name = orig_name;
    let bad_name_res = ALLOC
        .assert_zero_allocs("verify_artifact_provenance(invalid SBOM name)", || {
            verify_artifact_provenance(binary, &bad_sbom_name_signed, root_policy)
        });
    assert_eq!(
        bad_name_res,
        Err(PolicyViolation::InvalidSbomComponent { index: 0 })
    );

    let orig_sha = std::mem::replace(
        &mut prov.sbom[0].sha256_hex,
        "not-a-valid-sha256-digest".into(),
    );
    let bad_sbom_sha_signed = SignedSlsaProvenance::sign(prov, signing_key);
    prov.sbom[0].sha256_hex = orig_sha;
    let bad_sha_res = ALLOC.assert_zero_allocs(
        "verify_artifact_provenance(invalid SBOM sha256_hex)",
        || verify_artifact_provenance(binary, &bad_sbom_sha_signed, root_policy),
    );
    assert_eq!(
        bad_sha_res,
        Err(PolicyViolation::InvalidSbomComponent { index: 0 })
    );

    let orig_builder = std::mem::replace(&mut prov.builder_id, "https://evil.example/ci".into());
    let untrusted_signed = SignedSlsaProvenance::sign(prov, signing_key);
    prov.builder_id = orig_builder;
    let untrusted_res = ALLOC
        .assert_zero_allocs("verify_artifact_provenance(UntrustedBuilder)", || {
            verify_artifact_provenance(binary, &untrusted_signed, root_policy)
        });
    assert_eq!(
        untrusted_res,
        Err(PolicyViolation::UntrustedBuilder {
            expected: Cow::Borrowed("https://github.com/actions/runner"),
            actual: Cow::Borrowed("https://evil.example/ci"),
        })
    );

    let name_mismatch_res = ALLOC.assert_zero_allocs(
        "verify_artifact_provenance_digest(ArtifactNameMismatch)",
        || verify_artifact_provenance_digest(binary, Some("other-service"), &signed, root_policy),
    );
    assert_eq!(
        name_mismatch_res,
        Err(PolicyViolation::ArtifactNameMismatch {
            expected: Cow::Borrowed("other-service"),
            actual: Cow::Borrowed("edge-gateway"),
        })
    );

    let verified = Artifact::new("edge-gateway", binary.to_vec())
        .verify(&signed, root_policy)
        .expect("artifact provenance must verify");
    let digest = ALLOC.assert_zero_allocs("Artifact::sha256_digest", || *verified.sha256_digest());
    assert_eq!(digest.len(), 32);

    signed
}

fn assert_provenance_tamper_and_cap_budgets(
    binary: &[u8],
    signing_key: &SigningKey,
    root_policy: &TrustedRootPolicy,
    signed: &SignedSlsaProvenance,
) {
    let mut tampered_json: serde_json::Value =
        serde_json::to_value(signed).expect("serialize signed provenance");
    if let Some(first_byte) = tampered_json["payload_bytes"]
        .as_array_mut()
        .and_then(|arr| arr.first_mut())
    {
        let flipped = (first_byte.as_u64().unwrap_or(0) ^ 0xFF) & 0xFF;
        *first_byte = serde_json::Value::from(flipped);
    }
    let tampered_payload: SignedSlsaProvenance =
        serde_json::from_value(tampered_json).expect("deserialize tampered payload");
    let tampered_res = ALLOC.assert_max_allocs(
        "verify_artifact_provenance(tampered payload)",
        AllocDelta::new(1, 0),
        || verify_artifact_provenance(binary, &tampered_payload, root_policy),
    );
    assert_eq!(tampered_res, Err(PolicyViolation::InvalidSignature));

    let mut forged_json: serde_json::Value =
        serde_json::to_value(signed).expect("serialize signed provenance");
    let sig_hex = forged_json["signature"]
        .as_str()
        .expect("signature must be hex string");
    let first_nibble = if sig_hex.starts_with('0') { '1' } else { '0' };
    let mutated_sig = format!("{first_nibble}{}", &sig_hex[1..]);
    forged_json["signature"] = serde_json::Value::String(mutated_sig);
    let forged_sig: SignedSlsaProvenance =
        serde_json::from_value(forged_json).expect("deserialize forged signature");
    let forged_res = ALLOC.assert_max_allocs(
        "verify_artifact_provenance(forged signature)",
        AllocDelta::new(1, 0),
        || verify_artifact_provenance(binary, &forged_sig, root_policy),
    );
    assert_eq!(forged_res, Err(PolicyViolation::InvalidSignature));

    // Pre-auth OOM rejection: oversized payload (> 64 KiB) fails during streaming serde::Deserialize
    let oversized_json = format!(
        r#"{{"payload_bytes":[{}],"signature":"{}"}}"#,
        std::iter::repeat_n("1", MAX_PROVENANCE_PAYLOAD_BYTES + 1)
            .collect::<Vec<_>>()
            .join(","),
        "00".repeat(64)
    );
    assert!(
        serde_json::from_str::<SignedSlsaProvenance>(&oversized_json).is_err(),
        "oversized payload_bytes must fail inside serde::Deserialize"
    );

    // SlsaProvenance SBOM component cap and field length cap rejected with zero/bounded allocations
    let sbom_digest = compute_sha256_hex(binary);
    let mut too_many_sbom_prov = SlsaProvenance {
        artifact_name: "edge-gateway".into(),
        expected_sha256_hex: sbom_digest.clone(),
        builder_id: "https://github.com/actions/runner".into(),
        sbom: (0..=MAX_SBOM_COMPONENTS)
            .map(|i| SbomComponent {
                name: format!("c{i}"),
                version: "1".into(),
                sha256_hex: sbom_digest.clone(),
            })
            .collect(),
    };
    let too_many_sbom_signed = SignedSlsaProvenance::sign(&too_many_sbom_prov, signing_key);
    let sbom_cap_res = ALLOC.assert_max_allocs(
        "verify_artifact_provenance(SbomTooLarge)",
        AllocDelta::new(1, 0),
        || verify_artifact_provenance(binary, &too_many_sbom_signed, root_policy),
    );
    assert_eq!(
        sbom_cap_res,
        Err(PolicyViolation::SbomTooLarge {
            actual: MAX_SBOM_COMPONENTS + 1,
            max: MAX_SBOM_COMPONENTS,
        })
    );

    too_many_sbom_prov.sbom.truncate(1);
    too_many_sbom_prov.artifact_name = "x".repeat(MAX_PROVENANCE_FIELD_LEN + 1);
    let long_field_signed = SignedSlsaProvenance::sign(&too_many_sbom_prov, signing_key);
    let field_cap_res = ALLOC.assert_zero_allocs(
        "verify_artifact_provenance(ProvenanceFieldTooLarge)",
        || verify_artifact_provenance(binary, &long_field_signed, root_policy),
    );
    assert_eq!(
        field_cap_res,
        Err(PolicyViolation::ProvenanceFieldTooLarge {
            field: "artifact_name",
            actual: MAX_PROVENANCE_FIELD_LEN + 1,
            max: MAX_PROVENANCE_FIELD_LEN,
        })
    );
}

fn assert_isolation_policy_budgets() {
    let policy = IsolationPolicy::hardened_default()
        .validate_baseline()
        .expect("hardened default policy must validate");
    let allowed = ALLOC.assert_zero_allocs("IsolationPolicy::check_syscall(allowed)", || {
        policy.check_syscall("read")
    });
    assert_eq!(allowed, Ok(()));

    let denied = ALLOC.assert_zero_allocs("IsolationPolicy::check_syscall(denied)", || {
        policy.check_syscall("ptrace")
    });
    assert_eq!(
        denied,
        Err(PolicyViolation::DeniedSyscall(Cow::Borrowed("ptrace")))
    );

    let unknown_field_json = r#"{
        "allowed_syscalls": ["read"],
        "drop_all_caps": true,
        "drop_all_cap": false,
        "read_only_rootfs": true,
        "memory_limit_bytes": 65536,
        "pids_limit": 16
    }"#;
    assert!(
        serde_json::from_str::<IsolationPolicy>(unknown_field_json).is_err(),
        "IsolationPolicy must reject unknown JSON fields"
    );

    let exact_limit_json = format!(
        r#"{{"allowed_syscalls":[{}],"drop_all_caps":true,"read_only_rootfs":true,"memory_limit_bytes":65536,"pids_limit":16}}"#,
        (0..MAX_ALLOWED_SYSCALLS)
            .map(|i| format!(r#""sys_{i}""#))
            .collect::<Vec<_>>()
            .join(",")
    );
    let (exact_res, exact_stats) =
        ALLOC.measure_stats(|| serde_json::from_str::<IsolationPolicy>(&exact_limit_json));
    assert!(
        exact_res.is_ok(),
        "allowlist at exact MAX_ALLOWED_SYSCALLS limit must deserialize"
    );

    let big_excess_entry = "x".repeat(4096);
    let one_over_big_json = format!(
        r#"{{"allowed_syscalls":[{},"{big_excess_entry}"],"drop_all_caps":true,"read_only_rootfs":true,"memory_limit_bytes":65536,"pids_limit":16}}"#,
        (0..MAX_ALLOWED_SYSCALLS)
            .map(|i| format!(r#""sys_{i}""#))
            .collect::<Vec<_>>()
            .join(",")
    );
    let (one_over_res, one_over_stats) =
        ALLOC.measure_stats(|| serde_json::from_str::<IsolationPolicy>(&one_over_big_json));
    assert!(
        one_over_res.is_err(),
        "allowlist with MAX_ALLOWED_SYSCALLS + 1 entries must fail"
    );
    assert!(
        one_over_stats.bytes_allocated < exact_stats.bytes_allocated + 1024,
        "65th 4KiB syscall entry must be rejected before allocating an owned String: exact_bytes={}, one_over_bytes={}",
        exact_stats.bytes_allocated,
        one_over_stats.bytes_allocated
    );

    let oversized_array_json = format!(
        r#"{{"allowed_syscalls":[{}],"drop_all_caps":true,"read_only_rootfs":true,"memory_limit_bytes":65536,"pids_limit":16}}"#,
        (0..(MAX_ALLOWED_SYSCALLS * 4))
            .map(|i| format!(r#""sys_{i}""#))
            .collect::<Vec<_>>()
            .join(",")
    );
    let (oversized_arr_res, oversized_delta) =
        ALLOC.measure_allocs(|| serde_json::from_str::<IsolationPolicy>(&oversized_array_json));
    assert!(
        oversized_arr_res.is_err(),
        "oversized IsolationPolicy syscall array must fail during streaming Deserialize"
    );
    assert!(
        oversized_delta.allocs <= exact_stats.allocs + 6,
        "oversized allowlist allocated unexpected owned strings past cap: exact={exact_stats:?}, oversized={oversized_delta:?}"
    );
    let finite_realloc_budget = AllocDelta::new(MAX_ALLOWED_SYSCALLS + 32, 2);
    let budgeted_res = ALLOC.assert_max_allocs(
        "IsolationPolicy streaming oversized allowlist",
        finite_realloc_budget,
        || serde_json::from_str::<IsolationPolicy>(&oversized_array_json),
    );
    assert!(
        budgeted_res.is_err(),
        "oversized IsolationPolicy syscall array must fail within finite allocation budget"
    );

    let overlong_syscall = "a".repeat(MAX_SYSCALL_NAME_LEN * 64);
    let overlong_syscall_json = format!(
        r#"{{"allowed_syscalls":["{overlong_syscall}"],"drop_all_caps":true,"read_only_rootfs":true,"memory_limit_bytes":65536,"pids_limit":16}}"#,
    );
    let overlong_res = ALLOC.assert_max_allocs(
        "IsolationPolicy streaming overlong syscall name",
        AllocDelta::new(6, 2),
        || serde_json::from_str::<IsolationPolicy>(&overlong_syscall_json),
    );
    assert!(
        overlong_res.is_err(),
        "overlong syscall name must fail during streaming Deserialize"
    );

    for bad_name in ["", "read\0", "read\n", "READ", "../read", "rèad"] {
        let mut set = BTreeSet::new();
        set.insert(Cow::Borrowed(bad_name));
        let candidate = IsolationPolicy::hardened_default().with_allowed_syscalls(set);
        let bad_res = ALLOC.assert_zero_allocs("validate_baseline(InvalidSyscallName)", || {
            candidate.validate_baseline()
        });
        assert_eq!(
            bad_res,
            Err(PolicyViolation::InvalidSyscallName(Cow::Borrowed(bad_name)))
        );
    }
}

fn assert_policy_zero_allocs() {
    let binary = b"\x7fELF-level-11-zero-alloc-artifact-v1";
    let (signing_key, root_policy, mut prov) = sample_provenance(binary);
    let signed =
        assert_provenance_verify_zero_allocs(binary, &signing_key, &root_policy, &mut prov);
    assert_provenance_tamper_and_cap_budgets(binary, &signing_key, &root_policy, &signed);
    assert_isolation_policy_budgets();
}

fn assert_noise_into_zero_allocs() {
    let (initiator, responder) = establish_xx_session_pair().expect("handshake must succeed");
    let responder_pub: [u8; 32] = initiator
        .remote_static_public_key()
        .unwrap()
        .try_into()
        .unwrap();
    let initiator_pub: [u8; 32] = responder
        .remote_static_public_key()
        .unwrap()
        .try_into()
        .unwrap();
    let mut initiator = initiator.pin_remote_static(&responder_pub).unwrap();
    let mut responder = responder.pin_remote_static(&initiator_pub).unwrap();

    let plaintext = b"level-11-steady-state-zero-alloc-noise-frame";
    let mut ct_buf = [0u8; 128];
    let mut pt_buf = [0u8; 128];

    let ct_len = ALLOC
        .assert_zero_allocs("NoiseSession::encrypt_into", || {
            initiator.encrypt_into(plaintext, &mut ct_buf)
        })
        .expect("encrypt_into must succeed");

    let pt_len = ALLOC
        .assert_zero_allocs("NoiseSession::decrypt_into", || {
            responder.decrypt_into(&ct_buf[..ct_len], &mut pt_buf)
        })
        .expect("decrypt_into must succeed");
    assert_eq!(&pt_buf[..pt_len], plaintext);
}

/// Runs all level-11-security allocation budget assertions in a single test thread so the
/// global `CountingAllocator` observes deterministic counts without parallel test noise.
#[test]
fn level_11_zero_allocation_budgets() {
    assert_telemetry_zero_allocs();
    assert_policy_zero_allocs();
    assert_noise_into_zero_allocs();
}
