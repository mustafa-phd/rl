#![cfg(test)]

use std::borrow::Cow;

use ed25519_dalek::{Signer, SigningKey};
use level_11_security::policy::{
    Artifact, DSSE_SLSA_PAYLOAD_TYPE, MAX_PROVENANCE_FIELD_LEN, MAX_PROVENANCE_PAYLOAD_BYTES,
    MAX_SBOM_COMPONENTS, PolicyViolation, ProvenanceVerified, SbomComponent, SignedSlsaProvenance,
    SlsaProvenance, TrustedRootPolicy, Unverified, compute_sha256_hex, deploy_verified,
    verify_artifact_provenance,
};
use rl_test_utils::assert_send_sync;
use sha2::{Digest, Sha256};
use stack_buf_primitives::FixedAscii;

const SAMPLE_BINARY: &[u8] = b"\x7fELF-mock-release-binary-v1";
const TRUSTED_BUILDER: &str = "https://github.com/actions/runner";
const STACK_PAE_CAPACITY: usize = 4096 + 128;

fn sample_signing_key() -> SigningKey {
    SigningKey::from_bytes(&[0x42u8; 32])
}

fn other_signing_key() -> SigningKey {
    SigningKey::from_bytes(&[0x99u8; 32])
}

fn sample_policy(signing_key: &SigningKey) -> TrustedRootPolicy {
    TrustedRootPolicy::new(TRUSTED_BUILDER, signing_key.verifying_key())
}

fn sample_provenance(binary: &[u8]) -> SlsaProvenance {
    SlsaProvenance {
        artifact_name: "edge-gateway".into(),
        expected_sha256_hex: compute_sha256_hex(binary),
        builder_id: TRUSTED_BUILDER.into(),
        sbom: vec![SbomComponent {
            name: "snow".into(),
            version: "0.9".into(),
            sha256_hex: compute_sha256_hex(binary),
        }],
    }
}

fn sample_signed_with(
    binary: &[u8],
    signing_key: &SigningKey,
    mutate: impl FnOnce(&mut SlsaProvenance),
) -> SignedSlsaProvenance {
    let mut prov = sample_provenance(binary);
    mutate(&mut prov);
    SignedSlsaProvenance::sign(&prov, signing_key)
}

fn build_signed_wire(payload_bytes: &[u8], signature: &[u8; 64]) -> SignedSlsaProvenance {
    let sig_hex = FixedAscii::<128>::from_lower_hex(signature);
    let value = serde_json::json!({
        "payload_bytes": payload_bytes,
        "signature": sig_hex.as_str(),
    });
    serde_json::from_value(value).expect("deserialize constructed SignedSlsaProvenance")
}

fn sign_raw_dsse_pae(payload_bytes: &[u8], key: &SigningKey) -> SignedSlsaProvenance {
    let mut pae = format!(
        "DSSEv1 {} {} {} ",
        DSSE_SLSA_PAYLOAD_TYPE.len(),
        DSSE_SLSA_PAYLOAD_TYPE,
        payload_bytes.len()
    )
    .into_bytes();
    pae.extend_from_slice(payload_bytes);
    let sig = key.sign(&pae).to_bytes();
    build_signed_wire(payload_bytes, &sig)
}

fn push_sbom_components(
    sbom: &mut Vec<SbomComponent>,
    count: usize,
    name_prefix: &str,
    version: &str,
    digest: &str,
) {
    for i in 0..count {
        sbom.push(SbomComponent {
            name: format!("{name_prefix}{i:03}"),
            version: version.into(),
            sha256_hex: digest.into(),
        });
    }
}

#[test]
fn slsa_provenance_verifies_ed25519_signature_digest_builder_and_sbom() {
    let key = sample_signing_key();
    let policy = sample_policy(&key);
    let signed = SignedSlsaProvenance::sign(&sample_provenance(SAMPLE_BINARY), &key);

    assert_eq!(
        verify_artifact_provenance(SAMPLE_BINARY, &signed, &policy),
        Ok(())
    );

    let uppercase_digest = sample_signed_with(SAMPLE_BINARY, &key, |p| {
        p.expected_sha256_hex = p.expected_sha256_hex.to_ascii_uppercase();
    });
    assert_eq!(
        verify_artifact_provenance(SAMPLE_BINARY, &uppercase_digest, &policy),
        Ok(())
    );

    let malformed_hex = sample_signed_with(SAMPLE_BINARY, &key, |p| {
        p.expected_sha256_hex = "not-valid-hex".into();
    });
    assert_eq!(
        verify_artifact_provenance(SAMPLE_BINARY, &malformed_hex, &policy),
        Err(PolicyViolation::DigestMismatch)
    );

    assert_eq!(
        verify_artifact_provenance(b"tampered-binary", &signed, &policy),
        Err(PolicyViolation::DigestMismatch)
    );

    let evil_builder = sample_signed_with(SAMPLE_BINARY, &key, |p| {
        p.builder_id = "https://evil.example/ci".into();
    });
    assert!(matches!(
        verify_artifact_provenance(SAMPLE_BINARY, &evil_builder, &policy),
        Err(PolicyViolation::UntrustedBuilder { .. })
    ));

    let empty_policy = TrustedRootPolicy::new("", key.verifying_key());
    let empty_builder = sample_signed_with(SAMPLE_BINARY, &key, |p| p.builder_id.clear());
    assert_eq!(
        verify_artifact_provenance(SAMPLE_BINARY, &empty_builder, &empty_policy),
        Err(PolicyViolation::UntrustedBuilder {
            expected: Cow::Borrowed(""),
            actual: Cow::Borrowed(""),
        })
    );

    let empty_sbom = sample_signed_with(SAMPLE_BINARY, &key, |p| p.sbom.clear());
    assert_eq!(
        verify_artifact_provenance(SAMPLE_BINARY, &empty_sbom, &policy),
        Err(PolicyViolation::EmptySbom)
    );
}

#[test]
fn slsa_provenance_rejects_forged_signature_swapped_key_and_tampered_payload() {
    let key = sample_signing_key();
    let policy = sample_policy(&key);
    let signed = SignedSlsaProvenance::sign(&sample_provenance(SAMPLE_BINARY), &key);

    // 1. توقيع مزوّر (قلب بت واحد في التوقيع)
    let mut forged_sig_bytes = *signed.signature();
    forged_sig_bytes[0] ^= 0x01;
    let forged_sig = build_signed_wire(signed.payload_bytes(), &forged_sig_bytes);
    assert_eq!(
        verify_artifact_provenance(SAMPLE_BINARY, &forged_sig, &policy),
        Err(PolicyViolation::InvalidSignature)
    );
    assert_eq!(
        Artifact::new("edge-gateway", SAMPLE_BINARY.to_vec()).verify(&forged_sig, &policy),
        Err(PolicyViolation::InvalidSignature)
    );

    // 2. مفتاح تحقق مختلف في سياسة جذر الثقة (Swapped VerifyingKey)
    let wrong_key_policy = sample_policy(&other_signing_key());
    assert_eq!(
        verify_artifact_provenance(SAMPLE_BINARY, &signed, &wrong_key_policy),
        Err(PolicyViolation::InvalidSignature)
    );
    assert_eq!(
        Artifact::new("edge-gateway", SAMPLE_BINARY.to_vec()).verify(&signed, &wrong_key_policy),
        Err(PolicyViolation::InvalidSignature)
    );

    // 3. تلاعب ببايتات الحمولة الخام (payload_bytes)
    let mut tampered_bytes = signed.payload_bytes().to_vec();
    tampered_bytes[0] ^= 0xFF;
    let tampered_payload = build_signed_wire(&tampered_bytes, signed.signature());
    assert_eq!(
        verify_artifact_provenance(SAMPLE_BINARY, &tampered_payload, &policy),
        Err(PolicyViolation::InvalidSignature)
    );

    // 4. استبدال payload_bytes بحمولة معدَّلة مع إبقاء التوقيع القديم يفشل في verify_strict
    let mut attacker_prov = sample_provenance(b"attacker-binary");
    attacker_prov.expected_sha256_hex = compute_sha256_hex(b"attacker-binary");
    let swapped_payload = build_signed_wire(
        &SignedSlsaProvenance::canonical_payload_bytes(&attacker_prov),
        signed.signature(),
    );
    assert_eq!(
        verify_artifact_provenance(b"attacker-binary", &swapped_payload, &policy),
        Err(PolicyViolation::InvalidSignature)
    );

    // 5. فحص التوقيع يُنفَّذ قبل فك ترميز أي حقل (حتى مع بايتات مشوَّهة غير قابلة للفك)
    let forged_garbage = build_signed_wire(b"not-a-valid-canonical-provenance", signed.signature());
    assert_eq!(
        Artifact::new("edge-gateway", SAMPLE_BINARY.to_vec()).verify(&forged_garbage, &policy),
        Err(PolicyViolation::InvalidSignature)
    );
    assert_eq!(
        forged_garbage.verify_and_decode(&policy),
        Err(PolicyViolation::InvalidSignature)
    );
}

#[test]
fn signed_slsa_provenance_serde_roundtrip_and_streaming_size_cap() {
    use rl_test_utils::assert_send_sync;
    assert_send_sync::<SignedSlsaProvenance>();

    let key = sample_signing_key();
    let policy = sample_policy(&key);
    let original = sample_provenance(SAMPLE_BINARY);
    let signed = SignedSlsaProvenance::sign(&original, &key);
    let json = serde_json::to_string(&signed).expect("serialize signed provenance");
    let parsed: SignedSlsaProvenance =
        serde_json::from_str(&json).expect("deserialize signed provenance");
    assert_eq!(parsed, signed);
    assert_eq!(
        verify_artifact_provenance(SAMPLE_BINARY, &parsed, &policy),
        Ok(())
    );
    assert_eq!(parsed.verify_and_decode(&policy), Ok(original));

    // رفض أي حمولة تتجاوز MAX_PROVENANCE_PAYLOAD_BYTES تدفّقيًا أثناء serde::Deserialize
    let oversized_json = format!(
        r#"{{"payload_bytes":[{}],"signature":"{}"}}"#,
        std::iter::repeat_n("1", MAX_PROVENANCE_PAYLOAD_BYTES + 1)
            .collect::<Vec<_>>()
            .join(","),
        "00".repeat(64)
    );
    let err = serde_json::from_str::<SignedSlsaProvenance>(&oversized_json)
        .expect_err("oversized payload_bytes must fail inside serde::Deserialize");
    assert!(
        err.to_string().contains("exceeds max"),
        "unexpected serde error: {err}"
    );

    // رفض الحقول غير المعروفة (مثل حقول provenance المكرّرة القديمة)
    let legacy_dual_field_json = format!(
        r#"{{"provenance":{{"artifact_name":"a","expected_sha256_hex":"b","builder_id":"c","sbom":[]}},"payload_bytes":[1,2,3],"signature":"{}"}}"#,
        "00".repeat(64)
    );
    assert!(
        serde_json::from_str::<SignedSlsaProvenance>(&legacy_dual_field_json).is_err(),
        "legacy dual-field provenance JSON must be rejected"
    );
}

#[test]
fn slsa_provenance_rejects_malformed_sbom_components() {
    let key = sample_signing_key();
    let policy = sample_policy(&key);

    let empty_name = sample_signed_with(SAMPLE_BINARY, &key, |p| {
        p.sbom[0].name.clear();
    });
    assert_eq!(
        verify_artifact_provenance(SAMPLE_BINARY, &empty_name, &policy),
        Err(PolicyViolation::InvalidSbomComponent { index: 0 })
    );

    let whitespace_name = sample_signed_with(SAMPLE_BINARY, &key, |p| {
        p.sbom[0].name = " \t\n ".into();
    });
    assert_eq!(
        verify_artifact_provenance(SAMPLE_BINARY, &whitespace_name, &policy),
        Err(PolicyViolation::InvalidSbomComponent { index: 0 })
    );

    let empty_version = sample_signed_with(SAMPLE_BINARY, &key, |p| {
        p.sbom[0].version.clear();
    });
    assert_eq!(
        verify_artifact_provenance(SAMPLE_BINARY, &empty_version, &policy),
        Err(PolicyViolation::InvalidSbomComponent { index: 0 })
    );

    let whitespace_version = sample_signed_with(SAMPLE_BINARY, &key, |p| {
        p.sbom[0].version = "   ".into();
    });
    assert_eq!(
        verify_artifact_provenance(SAMPLE_BINARY, &whitespace_version, &policy),
        Err(PolicyViolation::InvalidSbomComponent { index: 0 })
    );

    let bad_sha = sample_signed_with(SAMPLE_BINARY, &key, |p| {
        p.sbom.push(SbomComponent {
            name: "sha2".into(),
            version: "0.10".into(),
            sha256_hex: "not-valid-sha256-hex".into(),
        });
    });
    assert_eq!(
        verify_artifact_provenance(SAMPLE_BINARY, &bad_sha, &policy),
        Err(PolicyViolation::InvalidSbomComponent { index: 1 })
    );
}

#[test]
fn bytesink_verifies_oversized_sbom_via_bounded_heap_fallback_and_rejects_above_max() {
    let key = sample_signing_key();
    let policy = sample_policy(&key);
    let digest = compute_sha256_hex(SAMPLE_BINARY);
    let oversized = sample_signed_with(SAMPLE_BINARY, &key, |p| {
        push_sbom_components(&mut p.sbom, 80, "crate-", "1.0.0", &digest);
    });
    assert!(
        oversized.payload_bytes().len() > STACK_PAE_CAPACITY,
        "oversized SBOM must exceed STACK_PAE_CAPACITY to exercise bounded heap fallback"
    );
    assert!(oversized.payload_bytes().len() <= MAX_PROVENANCE_PAYLOAD_BYTES);
    assert_eq!(
        verify_artifact_provenance(SAMPLE_BINARY, &oversized, &policy),
        Ok(())
    );

    // حمولة تتجاوز MAX_PROVENANCE_PAYLOAD_BYTES تُرفض قبل التحقق من التوقيع حتى لو كانت موقّعة
    let too_large = sample_signed_with(SAMPLE_BINARY, &key, |p| {
        push_sbom_components(&mut p.sbom, 700, "crate-oversized-", "1.0.0", &digest);
    });
    assert!(too_large.payload_bytes().len() > MAX_PROVENANCE_PAYLOAD_BYTES);
    assert_eq!(
        verify_artifact_provenance(SAMPLE_BINARY, &too_large, &policy),
        Err(PolicyViolation::ProvenanceTooLarge {
            actual: too_large.payload_bytes().len(),
            max: MAX_PROVENANCE_PAYLOAD_BYTES,
        })
    );
}

#[test]
fn canonical_decoder_rejects_trailing_and_truncated_bytes_even_when_signed() {
    let key = sample_signing_key();
    let policy = sample_policy(&key);
    let base = SignedSlsaProvenance::sign(&sample_provenance(SAMPLE_BINARY), &key);

    let mut with_trailing_bytes = base.payload_bytes().to_vec();
    with_trailing_bytes.push(0x00);
    // عبث بدون إعادة توقيع -> فشل التوقيع قبل فك الترميز
    let unsigned_trailing = build_signed_wire(&with_trailing_bytes, base.signature());
    assert_eq!(
        verify_artifact_provenance(SAMPLE_BINARY, &unsigned_trailing, &policy),
        Err(PolicyViolation::InvalidSignature)
    );
    // إعادة توقيع بايتات بها بايتات زائدة -> يجتاز التوقيع ثم يرفضه فاكّ الترميز القانوني
    let signed_trailing = sign_raw_dsse_pae(&with_trailing_bytes, &key);
    assert_eq!(
        verify_artifact_provenance(SAMPLE_BINARY, &signed_trailing, &policy),
        Err(PolicyViolation::InvalidSignature)
    );

    let mut truncated_bytes = base.payload_bytes().to_vec();
    truncated_bytes.pop();
    let signed_truncated = sign_raw_dsse_pae(&truncated_bytes, &key);
    assert_eq!(
        verify_artifact_provenance(SAMPLE_BINARY, &signed_truncated, &policy),
        Err(PolicyViolation::InvalidSignature)
    );
}

#[test]
fn canonical_decoder_enforces_sbom_component_and_field_length_caps() {
    let key = sample_signing_key();
    let policy = sample_policy(&key);
    let digest = compute_sha256_hex(SAMPLE_BINARY);

    // تجاوز MAX_SBOM_COMPONENTS ضمن حمولة أقل من 64 KiB يُرفض بـ SbomTooLarge
    let too_many_sbom = sample_signed_with(SAMPLE_BINARY, &key, |p| {
        p.sbom.clear();
        push_sbom_components(&mut p.sbom, MAX_SBOM_COMPONENTS + 1, "c", "1", &digest);
    });
    assert!(too_many_sbom.payload_bytes().len() <= MAX_PROVENANCE_PAYLOAD_BYTES);
    assert_eq!(
        verify_artifact_provenance(SAMPLE_BINARY, &too_many_sbom, &policy),
        Err(PolicyViolation::SbomTooLarge {
            actual: MAX_SBOM_COMPONENTS + 1,
            max: MAX_SBOM_COMPONENTS,
        })
    );
    assert_eq!(
        too_many_sbom.verify_and_decode(&policy),
        Err(PolicyViolation::SbomTooLarge {
            actual: MAX_SBOM_COMPONENTS + 1,
            max: MAX_SBOM_COMPONENTS,
        })
    );

    // تجاوز MAX_PROVENANCE_FIELD_LEN في اسم الثنائي أو حقل SBOM يُرفض بـ ProvenanceFieldTooLarge
    let long_artifact = sample_signed_with(SAMPLE_BINARY, &key, |p| {
        p.artifact_name = "a".repeat(MAX_PROVENANCE_FIELD_LEN + 1);
    });
    assert_eq!(
        verify_artifact_provenance(SAMPLE_BINARY, &long_artifact, &policy),
        Err(PolicyViolation::ProvenanceFieldTooLarge {
            field: "artifact_name",
            actual: MAX_PROVENANCE_FIELD_LEN + 1,
            max: MAX_PROVENANCE_FIELD_LEN,
        })
    );

    let long_sbom_name = sample_signed_with(SAMPLE_BINARY, &key, |p| {
        p.sbom[0].name = "k".repeat(MAX_PROVENANCE_FIELD_LEN + 1);
    });
    assert_eq!(
        long_sbom_name.verify_and_decode(&policy),
        Err(PolicyViolation::ProvenanceFieldTooLarge {
            field: "sbom.name",
            actual: MAX_PROVENANCE_FIELD_LEN + 1,
            max: MAX_PROVENANCE_FIELD_LEN,
        })
    );
}

#[test]
fn sealed_artifact_typestate_delegates_provenance_and_preserves_send_sync() {
    assert_send_sync::<Artifact<Unverified>>();
    assert_send_sync::<Artifact<ProvenanceVerified>>();
    assert_eq!(std::mem::size_of::<Unverified>(), 0);
    assert_eq!(std::mem::size_of::<ProvenanceVerified>(), 0);
    assert!(
        std::mem::size_of::<Artifact<Unverified>>()
            < std::mem::size_of::<Artifact<ProvenanceVerified>>(),
        "Artifact<Unverified> must not carry placeholder [0u8; 32] digest bytes"
    );

    let key = sample_signing_key();
    let policy = sample_policy(&key);
    let expected_digest: [u8; 32] = Sha256::digest(SAMPLE_BINARY).into();
    let expected_sha = compute_sha256_hex(SAMPLE_BINARY);
    let signed = SignedSlsaProvenance::sign(&sample_provenance(SAMPLE_BINARY), &key);

    let verified = Artifact::new("edge-gateway", SAMPLE_BINARY.to_vec())
        .verify(&signed, &policy)
        .expect("valid provenance must transition to ProvenanceVerified");
    assert_eq!(verified.name(), "edge-gateway");
    assert_eq!(verified.bytes(), SAMPLE_BINARY);
    assert_eq!(verified.sha256_digest(), &expected_digest);
    assert_eq!(verified.sha256_hex(), expected_sha);
    assert_eq!(deploy_verified(&verified), "edge-gateway");

    let tampered = Artifact::new("edge-gateway", b"tampered-binary".to_vec());
    assert_eq!(
        tampered.verify(&signed, &policy),
        Err(PolicyViolation::DigestMismatch)
    );

    let bad_builder_signed = sample_signed_with(SAMPLE_BINARY, &key, |p| {
        p.builder_id = "https://evil.example/ci".into();
    });
    let bad_builder = Artifact::new("edge-gateway", SAMPLE_BINARY.to_vec());
    assert!(matches!(
        bad_builder.verify(&bad_builder_signed, &policy),
        Err(PolicyViolation::UntrustedBuilder { .. })
    ));

    let empty_sbom = sample_signed_with(SAMPLE_BINARY, &key, |p| p.sbom.clear());
    let no_sbom = Artifact::new("edge-gateway", SAMPLE_BINARY.to_vec());
    assert_eq!(
        no_sbom.verify(&empty_sbom, &policy),
        Err(PolicyViolation::EmptySbom)
    );
}

#[test]
fn artifact_verify_rejects_mismatched_artifact_name_even_when_digest_matches() {
    let key = sample_signing_key();
    let policy = sample_policy(&key);
    let signed = SignedSlsaProvenance::sign(&sample_provenance(SAMPLE_BINARY), &key);

    let mismatched = Artifact::new("other-service", SAMPLE_BINARY.to_vec());
    assert_eq!(
        mismatched.verify(&signed, &policy),
        Err(PolicyViolation::ArtifactNameMismatch {
            expected: "other-service".into(),
            actual: "edge-gateway".into(),
        })
    );
}

#[test]
fn slsa_gate_rejects_forged_backdoor_artifact_without_trusted_ed25519_signature() {
    let trusted_key = sample_signing_key();
    let attacker_key = other_signing_key();
    let policy = sample_policy(&trusted_key);
    let backdoor_bytes = b"\x7fELF-backdoor-payload";

    // المهاجم يبني إثبات SLSA يحمل اسم "backdoor" وبصمة SHA-256 المطابقة وهوية الباني الموثوق
    // لكنه يوقّعه بمفتاحه الخاص (أو يزوّر التوقيع) — يجب رفضه بـ InvalidSignature!
    let attacker_prov = SlsaProvenance {
        artifact_name: "backdoor".into(),
        expected_sha256_hex: compute_sha256_hex(backdoor_bytes),
        builder_id: TRUSTED_BUILDER.into(),
        sbom: vec![SbomComponent {
            name: "backdoor".into(),
            version: "0.1.0".into(),
            sha256_hex: compute_sha256_hex(backdoor_bytes),
        }],
    };
    let forged_signed = SignedSlsaProvenance::sign(&attacker_prov, &attacker_key);
    let backdoor = Artifact::new("backdoor", backdoor_bytes.to_vec());
    assert_eq!(
        backdoor.verify(&forged_signed, &policy),
        Err(PolicyViolation::InvalidSignature)
    );
}
