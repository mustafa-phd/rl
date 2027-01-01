#![forbid(unsafe_code)]

//! اختبارات انحدار مترجمة لمقتطفات دروس المستوى 11 المستخرجة حيًّا عبر `rl-snippet-harness`.

use level_11_security::{
    cgroup::{CgroupError, CgroupV2 as CrateCgroupV2},
    hardening, policy, telemetry,
};

include!(concat!(env!("OUT_DIR"), "/lesson_snippets_gen.rs"));

#[path = "lesson_snippets/external_blocks.rs"]
mod external_blocks;

#[test]
fn l111_extracted_abi_and_vtable_snippets_preserve_layout_and_dispatch() {
    use l111_verifier_vtable::{Gate, Verifier};

    l111_verifier_vtable::run();
    let gate = Gate { key: 0xDEAD_BEEF };
    let dyn_gate: &dyn Verifier = &gate;
    assert!(dyn_gate.check(0xDEAD_BEEF));
    assert!(!dyn_gate.check(0x1234));

    assert_eq!(l111_niche_sizes::run(), (8, 8, 1));
}

#[test]
fn l112_extracted_ct_lookup_selects_every_sbox_entry_without_secret_indexing() {
    l112_ct_lookup::run();
    let sbox = [0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5];
    for (idx, &expected) in sbox.iter().enumerate() {
        assert_eq!(l112_ct_lookup::ct_lookup(&sbox, idx), expected);
    }
    assert_eq!(l112_ct_lookup::ct_lookup(&sbox, 99), 0);

    l112_spectre_read_window::run();
    let data = [10u8, 20, 30, 40];
    assert_eq!(
        l112_spectre_read_window::spectre_read_window(&data, 1, 2),
        Some(40)
    );
    assert_eq!(
        l112_spectre_read_window::spectre_read_window(&data, 3, 1),
        None
    );
    assert_eq!(
        l112_spectre_read_window::spectre_read_window(&data, usize::MAX, 1),
        None
    );

    l112_ct_swap::run();
    let mut x = 11u64;
    let mut y = 22u64;
    l112_ct_swap::ct_swap(false, &mut x, &mut y);
    assert_eq!((x, y), (11, 22));
    l112_ct_swap::ct_swap(true, &mut x, &mut y);
    assert_eq!((x, y), (22, 11));

    let tag = [0x5Au8; 32];
    let (ok_choice, ok_val) =
        l112_ext_verify_tag_and_select::verify_tag_and_select(&tag, &tag, 777, 0);
    assert!(bool::from(ok_choice));
    assert_eq!(ok_val, 777);
    let (bad_choice, bad_val) =
        l112_ext_verify_tag_and_select::verify_tag_and_select(&tag, &[0x00; 32], 777, 0);
    assert!(!bool::from(bad_choice));
    assert_eq!(bad_val, 0);

    assert_eq!(
        l112_ext_secret_primitives_demo::secret_primitives_demo(),
        ()
    );
}

#[test]
fn l113_extracted_pinned_key_verifier_accepts_exact_match_and_rejects_mismatch() {
    l113_verify_pinned_key::run();
    assert!(l113_verify_pinned_key::verify_pinned_key(
        &[0x12, 0x34, 0x56, 0x78],
        &[0x12, 0x34, 0x56, 0x78]
    ));
    assert!(!l113_verify_pinned_key::verify_pinned_key(
        &[0x12, 0x34, 0x56, 0x78],
        &[0x12, 0x34, 0x56, 0x79]
    ));
}

#[test]
fn l114_extracted_io_uring_and_isolation_snippets_enforce_atomic_bounds() {
    use l114_check_quota::{MemoryQuotaError as CheckQuotaError, check_quota};
    use l114_collect_bounded_syscalls::{SyscallListError, collect_bounded_syscalls};
    use l114_container_quota::{ContainerQuota, QuotaError as ContainerQuotaError};
    use l114_io_uring_sim::{CqEntry, IoUringSim};

    l114_check_quota::run();
    assert_eq!(check_quota(10, 5, 20), Ok(15));
    assert_eq!(
        check_quota(10, 11, 20),
        Err(CheckQuotaError::MemoryLimitExceeded)
    );
    assert_eq!(
        check_quota(u64::MAX, 1, u64::MAX),
        Err(CheckQuotaError::MemoryLimitExceeded)
    );

    l114_io_uring_sim::run();
    let mut sim = IoUringSim::new();
    assert_eq!(sim.submit_batch(), 0);
    assert_eq!(sim.pop_cqe(), None);
    sim.push_sqe(10, 128);
    sim.push_sqe(11, 256);
    assert_eq!(sim.submit_batch(), 2);
    assert_eq!(
        sim.pop_cqe(),
        Some(CqEntry {
            user_data: 10,
            result: 128
        })
    );
    assert_eq!(
        sim.pop_cqe(),
        Some(CqEntry {
            user_data: 11,
            result: 256
        })
    );
    assert_eq!(sim.pop_cqe(), None);

    l114_container_quota::run();
    let mut q = ContainerQuota {
        mem_max: 2048,
        pids_max: 3,
        mem_used: 1024,
        pids_used: 1,
    };
    assert_eq!(q.reserve(512, 2), Ok(()));
    assert_eq!((q.mem_used, q.pids_used), (1536, 3));
    assert_eq!(
        q.reserve(1024, 0),
        Err(ContainerQuotaError::MemoryLimitExceeded)
    );
    assert_eq!((q.mem_used, q.pids_used), (1536, 3));

    l114_is_valid_syscall_name::run();
    assert!(l114_is_valid_syscall_name::is_valid_syscall_name("read"));
    assert!(l114_is_valid_syscall_name::is_valid_syscall_name(
        "io_uring_enter"
    ));
    assert!(!l114_is_valid_syscall_name::is_valid_syscall_name(""));
    assert!(!l114_is_valid_syscall_name::is_valid_syscall_name("READ"));
    assert!(!l114_is_valid_syscall_name::is_valid_syscall_name(
        "open;rm"
    ));

    l114_collect_bounded_syscalls::run();
    assert_eq!(
        collect_bounded_syscalls(&["read", "write"]).unwrap(),
        vec!["read".to_string(), "write".to_string()]
    );
    assert!(matches!(
        collect_bounded_syscalls(&["bad-name"]),
        Err(SyscallListError::InvalidSyscallName)
    ));
}

#[test]
fn l115_extracted_observability_snippets_propagate_trace_context() {
    use l115_otel_span::{OtelSpan, child_span};

    l115_otel_span::run();
    let root = OtelSpan {
        trace_id: 0x4bf92f3577b34da6a3ce929d0e0e4736_u128,
        span_id: 1,
        parent_id: None,
        op: "release",
    };
    let child = child_span("edge-gw", &root);
    let nested = child_span("db_query", &child);
    assert_eq!(nested.trace_id, root.trace_id);
    assert_eq!(nested.parent_id, Some(child.span_id));
    assert_ne!(nested.span_id, child.span_id);

    let valid = "v1:00f067aa0ba902b7:1a2b3c4d:1";
    assert_eq!(
        l115_parse_span_link::parse_span_link(valid),
        Some(("00f067aa0ba902b7", "1a2b3c4d", true))
    );
    assert_eq!(
        l115_parse_span_link::parse_span_link("v1:0000000000000000:1a2b3c4d:1"),
        None
    );
    assert_eq!(l115_parse_span_link::parse_span_link("invalid"), None);
    let (parent_tp, child_tp) = l115_traceparent_format::run();
    assert_eq!(
        parent_tp,
        "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00"
    );
    assert!(child_tp.ends_with("-01"));
    let pae = l115_ext_verify_and_decode::encode_dsse_pae(
        "application/vnd.in-toto+json",
        b"artifact=edge-gw;slsa=v1",
    );
    assert_eq!(pae.len(), 66);
    assert!(pae.starts_with(b"DSSEv1 28 "));
    l113_noise_pin::run();
    let key = [0xA5u8; 32];
    assert!(
        l113_noise_pin::noise_pin::NoiseSession::from_handshake(key)
            .pin_remote_static(&key)
            .is_ok()
    );
    assert!(
        l113_noise_pin::noise_pin::NoiseSession::from_handshake(key)
            .pin_remote_static(&[0x5Au8; 32])
            .is_err()
    );
    l113_pinned_noise_session::run();
    let mut sess = l113_pinned_noise_session::PinnedNoiseSession {
        remote_static: [0xA5u8; 32],
    };
    assert_eq!(sess.encrypt(b"hello-noise"), Ok(b"hello-noise".to_vec()));
    assert!(sess.encrypt(&vec![0u8; 65_536]).is_err());
    let parsed =
        telemetry::parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00")
            .expect("valid W3C traceparent");
    assert_eq!(parsed.trace_id(), "4bf92f3577b34da6a3ce929d0e0e4736");
}

#[test]
fn l11_companion_crate_parity_matches_extracted_snippets() {
    let sbox = [0x63u8, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5];
    for idx in 0..sbox.len() {
        assert_eq!(
            hardening::ct_lookup(&sbox, idx),
            l112_ct_lookup::ct_lookup(&sbox, idx)
        );
    }

    l112_gate_value::run();
    assert_eq!(
        l112_gate_value::gate_value(true, 0x1234),
        (u32::MAX, 0x1234)
    );
    assert_eq!(l112_gate_value::gate_value(false, 0x1234), (0, 0));

    assert_eq!(l114_cq_drain::run(), (vec![10, 20], vec![30, 40]));
    l114_cgroup_v2::run();
    let mut snip_cg = l114_cgroup_v2::CgroupV2 {
        mem_max_kb: 100,
        mem_used_kb: 80,
    };
    assert!(!snip_cg.try_alloc(30));
    snip_cg.release(50);
    assert!(snip_cg.try_alloc(30));
    assert_eq!(snip_cg.mem_used_kb, 60);
    let mut crate_cg = CrateCgroupV2::new(100, 4);
    assert_eq!(crate_cg.try_admit(80, 2), Ok(()));
    assert_eq!(
        crate_cg.try_admit(30, 1),
        Err(CgroupError::MemoryLimitExceeded)
    );
    assert_eq!(
        policy::isolation::is_valid_syscall_name("io_uring_enter"),
        l114_is_valid_syscall_name::is_valid_syscall_name("io_uring_enter")
    );
    assert_eq!(
        policy::isolation::is_valid_syscall_name("open;rm"),
        l114_is_valid_syscall_name::is_valid_syscall_name("open;rm")
    );
}

#[test]
fn l115_ext_verify_and_decode_rejects_payload_substitution() {
    use ed25519_dalek::{Signer as _, SigningKey};
    use l115_ext_verify_and_decode::{
        DSSE_PAYLOAD_TYPE, ProvenanceError, encode_dsse_pae, verify_and_decode,
    };

    let signing_key = SigningKey::from_bytes(&[0x42u8; 32]);
    let verifying_key = signing_key.verifying_key();
    let payload = b"artifact=edge-gw;slsa=v1";
    let pae = encode_dsse_pae(DSSE_PAYLOAD_TYPE, payload);
    let valid_sig = signing_key.sign(&pae);

    assert_eq!(
        verify_and_decode(&verifying_key, payload, &valid_sig),
        Ok("artifact=edge-gw;slsa=v1")
    );
    // Payload substitution with the same valid signature MUST fail.
    assert_eq!(
        verify_and_decode(&verifying_key, b"artifact=backdoor;slsa=v1", &valid_sig),
        Err(ProvenanceError::InvalidSignature)
    );
    assert_eq!(
        verify_and_decode(&verifying_key, &[0xff, 0xfe], &valid_sig),
        Err(ProvenanceError::InvalidSignature)
    );
    let oversized = vec![b'a'; 64 * 1024 + 1];
    assert_eq!(
        verify_and_decode(&verifying_key, &oversized, &valid_sig),
        Err(ProvenanceError::PayloadTooLarge)
    );
    let long_field = vec![b'x'; 257];
    let long_sig = signing_key.sign(&encode_dsse_pae(DSSE_PAYLOAD_TYPE, &long_field));
    assert_eq!(
        verify_and_decode(&verifying_key, &long_field, &long_sig),
        Err(ProvenanceError::FieldTooLong)
    );
}

#[test]
fn l115_ext_slsa_verifier_uses_big_endian_dsse_pae_framing() {
    use ed25519_dalek::{Signer as _, SigningKey};
    use l115_ext_slsa_verifier::{
        SlsaError as ProvenanceError, SlsaVerifier, encode_canonical_fields,
    };

    let pae = encode_canonical_fields(&["edge-gw", "e3b0", "gha"]);
    let expected_prefix = b"DSSEv1 28 application/vnd.in-toto+json ";
    assert!(
        pae.starts_with(expected_prefix),
        "expected DSSEv1 PAE prefix, got {:?}",
        String::from_utf8_lossy(&pae[..pae.len().min(48)])
    );
    let after_prefix = &pae[expected_prefix.len()..];
    let space_pos = after_prefix
        .iter()
        .position(|&b| b == b' ')
        .expect("payload length delimiter");
    let framed_payload = &after_prefix[space_pos + 1..];
    assert_eq!(&framed_payload[..8], &3u64.to_be_bytes());
    assert_eq!(&framed_payload[8..16], &7u64.to_be_bytes());
    assert_eq!(&framed_payload[16..23], b"edge-gw");

    let signing_key = SigningKey::from_bytes(&[0x5Au8; 32]);
    let verifier = SlsaVerifier::new(signing_key.verifying_key());
    let sig = signing_key.sign(&pae);
    assert_eq!(
        verifier.verify_fields(&["edge-gw", "e3b0", "gha"], &sig),
        Ok(())
    );
    assert_eq!(
        verifier.verify_fields(&["backdoor", "e3b0", "gha"], &sig),
        Err(ProvenanceError::InvalidSignature)
    );
}

#[test]
fn l113_ext_hsm_signing_key_matches_wrapped_signer_algorithm() {
    use l113_ext_hsm_signing_key::{HsmKeyError, HsmSigningKey};
    use rustls::{
        SignatureAlgorithm, SignatureScheme,
        sign::{Signer, SigningKey},
    };

    #[derive(Debug, Clone)]
    struct MockHsmSigner(SignatureScheme);

    impl Signer for MockHsmSigner {
        fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
            Ok(message.to_vec())
        }

        fn scheme(&self) -> SignatureScheme {
            self.0
        }
    }

    let ed_key =
        HsmSigningKey::try_new(MockHsmSigner(SignatureScheme::ED25519)).expect("valid Ed25519");
    assert_eq!(ed_key.algorithm(), SignatureAlgorithm::ED25519);
    assert!(ed_key.choose_scheme(&[SignatureScheme::ED25519]).is_some());
    assert!(
        ed_key
            .choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256])
            .is_none()
    );

    let ecdsa_key = HsmSigningKey::try_new(MockHsmSigner(SignatureScheme::ECDSA_NISTP256_SHA256))
        .expect("valid ECDSA P-256");
    assert_eq!(ecdsa_key.algorithm(), SignatureAlgorithm::ECDSA);
    assert!(
        ecdsa_key
            .choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256])
            .is_some()
    );
    assert!(
        ecdsa_key
            .choose_scheme(&[SignatureScheme::ED25519])
            .is_none()
    );

    let rsa_key = HsmSigningKey::try_new(MockHsmSigner(SignatureScheme::RSA_PSS_SHA256))
        .expect("valid RSA-PSS");
    assert_eq!(rsa_key.algorithm(), SignatureAlgorithm::RSA);

    let unknown = SignatureScheme::Unknown(0xFFFF);
    assert_eq!(
        HsmSigningKey::try_new(MockHsmSigner(unknown)).unwrap_err(),
        HsmKeyError::UnsupportedScheme(unknown)
    );
}
