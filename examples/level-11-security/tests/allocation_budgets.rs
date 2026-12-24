use std::borrow::Cow;

use ed25519_dalek::SigningKey;
use level_11_security::noise_transport::establish_xx_session_pair;
use level_11_security::policy::provenance::verify_artifact_provenance_digest;
use level_11_security::policy::{
    Artifact, IsolationPolicy, MAX_PROVENANCE_PAYLOAD_BYTES, PolicyViolation, SbomComponent,
    SignedSlsaProvenance, SlsaProvenance, TrustedRootPolicy, compute_sha256_hex,
    verify_artifact_provenance,
};
use level_11_security::telemetry::parse_traceparent;
use rl_alloc_counter::{AllocDelta, CountingAllocator};

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator::new();

fn assert_telemetry_zero_allocs() {
    let valid_header = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    let invalid_header = "00-00000000000000000000000000000000-00f067aa0ba902b7-01";

    let (ctx, parse_delta) = ALLOC.measure_allocs(|| parse_traceparent(valid_header));
    let ctx = ctx.expect("valid W3C traceparent must parse");
    assert_eq!(
        parse_delta,
        AllocDelta::ZERO,
        "parse_traceparent(valid) must perform zero heap allocations: {parse_delta:?}"
    );
    assert_eq!(ctx.trace_id(), "4bf92f3577b34da6a3ce929d0e0e4736");
    assert_eq!(ctx.parent_id(), "00f067aa0ba902b7");
    assert_eq!(ctx.flags(), "01");

    let (rejected, reject_delta) = ALLOC.measure_allocs(|| parse_traceparent(invalid_header));
    assert_eq!(rejected, None);
    assert_eq!(
        reject_delta,
        AllocDelta::ZERO,
        "parse_traceparent(invalid) must perform zero heap allocations: {reject_delta:?}"
    );

    let (child, child_delta) = ALLOC.measure_allocs(|| ctx.child_traceparent("b7ad6b7169203331"));
    let child = child.expect("valid child span id must format");
    assert_eq!(
        child_delta,
        AllocDelta::ZERO,
        "TraceContext::child_traceparent must perform zero heap allocations: {child_delta:?}"
    );
    assert_eq!(
        child,
        "00-4bf92f3577b34da6a3ce929d0e0e4736-b7ad6b7169203331-01"
    );
}

fn assert_policy_zero_allocs() {
    let binary = b"\x7fELF-level-11-zero-alloc-artifact-v1";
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
    let signed = SignedSlsaProvenance::sign(prov.clone(), &signing_key);

    let mut upper_prov = prov.clone();
    upper_prov.expected_sha256_hex = upper_prov.expected_sha256_hex.to_ascii_uppercase();
    let upper_signed = SignedSlsaProvenance::sign(upper_prov, &signing_key);

    let (res, delta) =
        ALLOC.measure_allocs(|| verify_artifact_provenance(binary, &signed, &root_policy));
    assert_eq!(res, Ok(()));
    assert_eq!(
        delta,
        AllocDelta::ZERO,
        "verify_artifact_provenance(lowercase) must perform zero heap allocations: {delta:?}"
    );

    let (upper_res, upper_delta) =
        ALLOC.measure_allocs(|| verify_artifact_provenance(binary, &upper_signed, &root_policy));
    assert_eq!(upper_res, Ok(()));
    assert_eq!(
        upper_delta,
        AllocDelta::ZERO,
        "verify_artifact_provenance(uppercase) must perform zero heap allocations: {upper_delta:?}"
    );

    let (mismatch_res, mismatch_delta) =
        ALLOC.measure_allocs(|| verify_artifact_provenance(b"tampered", &signed, &root_policy));
    assert_eq!(mismatch_res, Err(PolicyViolation::DigestMismatch));
    assert_eq!(
        mismatch_delta,
        AllocDelta::ZERO,
        "verify_artifact_provenance(mismatch) must perform zero heap allocations: {mismatch_delta:?}"
    );

    let mut tampered_json: serde_json::Value =
        serde_json::to_value(&signed).expect("serialize signed provenance");
    if let Some(first_byte) = tampered_json["payload_bytes"]
        .as_array_mut()
        .and_then(|arr| arr.first_mut())
    {
        let flipped = (first_byte.as_u64().unwrap_or(0) ^ 0xFF) & 0xFF;
        *first_byte = serde_json::Value::from(flipped);
    }
    let tampered_payload: SignedSlsaProvenance =
        serde_json::from_value(tampered_json).expect("deserialize tampered payload");
    let (tampered_res, tampered_delta) = ALLOC
        .measure_allocs(|| verify_artifact_provenance(binary, &tampered_payload, &root_policy));
    assert_eq!(tampered_res, Err(PolicyViolation::InvalidSignature));
    assert!(
        tampered_delta.allocs <= 1 && tampered_delta.reallocs == 0,
        "verify_artifact_provenance(tampered payload) must reject before canonical decoding (at most signature::Error box): {tampered_delta:?}"
    );

    let mut forged_json: serde_json::Value =
        serde_json::to_value(&signed).expect("serialize signed provenance");
    let sig_hex = forged_json["signature"]
        .as_str()
        .expect("signature must be hex string");
    let first_nibble = if sig_hex.starts_with('0') { '1' } else { '0' };
    let mutated_sig = format!("{first_nibble}{}", &sig_hex[1..]);
    forged_json["signature"] = serde_json::Value::String(mutated_sig);
    let forged_sig: SignedSlsaProvenance =
        serde_json::from_value(forged_json).expect("deserialize forged signature");
    let (forged_res, forged_delta) =
        ALLOC.measure_allocs(|| verify_artifact_provenance(binary, &forged_sig, &root_policy));
    assert_eq!(forged_res, Err(PolicyViolation::InvalidSignature));
    assert!(
        forged_delta.allocs <= 1 && forged_delta.reallocs == 0,
        "verify_artifact_provenance(forged signature) may only allocate signature::Error source box: {forged_delta:?}"
    );

    let mut bad_sbom_name_prov = prov.clone();
    bad_sbom_name_prov.sbom[0].name = "   ".into();
    let bad_sbom_name_signed = SignedSlsaProvenance::sign(bad_sbom_name_prov, &signing_key);
    let (bad_name_res, bad_name_delta) = ALLOC
        .measure_allocs(|| verify_artifact_provenance(binary, &bad_sbom_name_signed, &root_policy));
    assert_eq!(
        bad_name_res,
        Err(PolicyViolation::InvalidSbomComponent { index: 0 })
    );
    assert_eq!(
        bad_name_delta,
        AllocDelta::ZERO,
        "verify_artifact_provenance(invalid SBOM name) must perform zero heap allocations: {bad_name_delta:?}"
    );

    let mut bad_sbom_sha_prov = prov.clone();
    bad_sbom_sha_prov.sbom[0].sha256_hex = "not-a-valid-sha256-digest".into();
    let bad_sbom_sha_signed = SignedSlsaProvenance::sign(bad_sbom_sha_prov, &signing_key);
    let (bad_sha_res, bad_sha_delta) = ALLOC
        .measure_allocs(|| verify_artifact_provenance(binary, &bad_sbom_sha_signed, &root_policy));
    assert_eq!(
        bad_sha_res,
        Err(PolicyViolation::InvalidSbomComponent { index: 0 })
    );
    assert_eq!(
        bad_sha_delta,
        AllocDelta::ZERO,
        "verify_artifact_provenance(invalid SBOM sha256_hex) must perform zero heap allocations: {bad_sha_delta:?}"
    );

    // Pre-auth OOM rejection: oversized payload (> 64 KiB) fails during streaming serde::Deserialize
    // without ever constructing SlsaProvenance or allocating beyond the cap.
    let oversized_json = format!(
        r#"{{"payload_bytes":[{}],"signature":"{}"}}"#,
        std::iter::repeat_n("1", MAX_PROVENANCE_PAYLOAD_BYTES + 1)
            .collect::<Vec<_>>()
            .join(","),
        "00".repeat(64)
    );
    let oversized_de_res = serde_json::from_str::<SignedSlsaProvenance>(&oversized_json);
    assert!(
        oversized_de_res.is_err(),
        "oversized payload_bytes must fail inside serde::Deserialize"
    );

    // Zero heap allocations on UntrustedBuilder error path (borrowed Cow<'a, str>)
    let mut untrusted_prov = prov;
    untrusted_prov.builder_id = "https://evil.example/ci".into();
    let untrusted_signed = SignedSlsaProvenance::sign(untrusted_prov, &signing_key);
    let (untrusted_res, untrusted_delta) = ALLOC
        .measure_allocs(|| verify_artifact_provenance(binary, &untrusted_signed, &root_policy));
    assert_eq!(
        untrusted_res,
        Err(PolicyViolation::UntrustedBuilder {
            expected: Cow::Borrowed("https://github.com/actions/runner"),
            actual: Cow::Borrowed("https://evil.example/ci"),
        })
    );
    assert_eq!(
        untrusted_delta,
        AllocDelta::ZERO,
        "verify_artifact_provenance(UntrustedBuilder) must perform zero heap allocations: {untrusted_delta:?}"
    );

    // Zero heap allocations on ArtifactNameMismatch error path (borrowed Cow<'a, str>)
    let (name_mismatch_res, name_mismatch_delta) = ALLOC.measure_allocs(|| {
        verify_artifact_provenance_digest(binary, Some("other-service"), &signed, &root_policy)
    });
    assert_eq!(
        name_mismatch_res,
        Err(PolicyViolation::ArtifactNameMismatch {
            expected: Cow::Borrowed("other-service"),
            actual: Cow::Borrowed("edge-gateway"),
        })
    );
    assert_eq!(
        name_mismatch_delta,
        AllocDelta::ZERO,
        "verify_artifact_provenance_digest(ArtifactNameMismatch) must perform zero heap allocations: {name_mismatch_delta:?}"
    );

    let verified = Artifact::new("edge-gateway", binary.to_vec())
        .verify(&signed, &root_policy)
        .expect("artifact provenance must verify");

    let (digest, digest_delta) = ALLOC.measure_allocs(|| *verified.sha256_digest());
    assert_eq!(
        digest_delta,
        AllocDelta::ZERO,
        "Artifact::sha256_digest must perform zero heap allocations: {digest_delta:?}"
    );
    assert_eq!(digest.len(), 32);

    let policy = IsolationPolicy::hardened_default()
        .validate_baseline()
        .expect("hardened default policy must validate");
    let (allowed, check_delta) = ALLOC.measure_allocs(|| policy.check_syscall("read"));
    assert_eq!(allowed, Ok(()));
    assert_eq!(
        check_delta,
        AllocDelta::ZERO,
        "IsolationPolicy<Validated>::check_syscall(allowed) must perform zero heap allocations: {check_delta:?}"
    );

    let (denied, deny_delta) = ALLOC.measure_allocs(|| policy.check_syscall("ptrace"));
    assert_eq!(
        denied,
        Err(PolicyViolation::DeniedSyscall(Cow::Borrowed("ptrace")))
    );
    assert_eq!(
        deny_delta,
        AllocDelta::ZERO,
        "IsolationPolicy<Validated>::check_syscall(denied) must perform zero heap allocations: {deny_delta:?}"
    );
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

    let (ct_len, enc_delta) =
        ALLOC.measure_allocs(|| initiator.encrypt_into(plaintext, &mut ct_buf));
    let ct_len = ct_len.expect("encrypt_into must succeed");
    assert_eq!(
        enc_delta,
        AllocDelta::ZERO,
        "NoiseSession::encrypt_into must perform zero heap allocations: {enc_delta:?}"
    );

    let (pt_len, dec_delta) =
        ALLOC.measure_allocs(|| responder.decrypt_into(&ct_buf[..ct_len], &mut pt_buf));
    let pt_len = pt_len.expect("decrypt_into must succeed");
    assert_eq!(
        dec_delta,
        AllocDelta::ZERO,
        "NoiseSession::decrypt_into must perform zero heap allocations: {dec_delta:?}"
    );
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
