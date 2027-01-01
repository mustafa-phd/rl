#![forbid(unsafe_code)]

mod drills_self_checks;

use ex_guard_kit::{DEFAULT_TRAIT_PATH, DrillContract, DrillSuite, SealedTypestateWitnessSpec};

const TYPESTATE_SPECS: &[SealedTypestateWitnessSpec] = &[
    SealedTypestateWitnessSpec {
        file_name: "02_bgp_rpki_typestate.rs",
        state_markers: &["Unverified", "RoaVerified"],
        state_trait: ("RouteStage", "sealed::Sealed"),
        container_type: "BgpRoute",
        container_fields: &["asn", "prefix_len", "_stage"],
        witness_type: "RoaPermit",
        witness_fields: &["0"],
        transition_method: "verify_rpki",
        entry_fn: "announce_prefix",
        entry_calls: &["issue_roa_permit", "draft", "verify_rpki", "advertise"],
    },
    SealedTypestateWitnessSpec {
        file_name: "03_quic_zero_rtt_typestate.rs",
        state_markers: &["Unchecked", "ReplayChecked"],
        state_trait: ("RequestStage", "sealed::Sealed"),
        container_type: "ZeroRttRequest",
        container_fields: &["stream_id", "_stage"],
        witness_type: "AntiReplayToken",
        witness_fields: &["0"],
        transition_method: "verify_replay",
        entry_fn: "dispatch_zero_rtt",
        entry_calls: &[
            "issue_anti_replay_token",
            "incoming",
            "verify_replay",
            "dispatch",
        ],
    },
    SealedTypestateWitnessSpec {
        file_name: "04_wireguard_cryptokey_typestate.rs",
        state_markers: &["Unauthenticated", "Authenticated"],
        state_trait: ("SessionStage", "sealed::Sealed"),
        container_type: "WgSession",
        container_fields: &["peer_id", "_stage"],
        witness_type: "HandshakeProof",
        witness_fields: &["0"],
        transition_method: "authenticate",
        entry_fn: "forward_tunnel_packet",
        entry_calls: &[
            "verify_noise_handshake",
            "new_peer",
            "authenticate",
            "forward",
        ],
    },
    SealedTypestateWitnessSpec {
        file_name: "05_zero_trust_access_typestate.rs",
        state_markers: &["Unverified", "Verified"],
        state_trait: ("AccessStage", "sealed::Sealed"),
        container_type: "AccessRequest",
        container_fields: &["app_id", "_stage"],
        witness_type: "AccessProof",
        witness_fields: &["0"],
        transition_method: "verify_access",
        entry_fn: "proxy_private_app",
        entry_calls: &[
            "verify_identity_and_posture",
            "incoming",
            "verify_access",
            "forward_to_app",
        ],
    },
    SealedTypestateWitnessSpec {
        file_name: "06_s3_presigned_typestate.rs",
        state_markers: &["Unsigned", "Authorized"],
        state_trait: ("SignStage", "sealed::Sealed"),
        container_type: "S3ObjectReq",
        container_fields: &["object_id", "_stage"],
        witness_type: "SigV4Grant",
        witness_fields: &["0"],
        transition_method: "authorize",
        entry_fn: "serve_presigned_object",
        entry_calls: &["verify_sigv4", "open", "authorize", "stream_object"],
    },
];

pub(crate) fn drill_contract(file_name: &'static str) -> DrillContract {
    if file_name == "01_cgnat_private_pool.rs" {
        return DrillContract::new("01_cgnat_private_pool.rs")
            .forbid_unsafe_attr()
            .private_encapsulated_struct("SharedPort", &["0"])
            .forbid_trait_on_type("SharedPort", "Default")
            .require_fn_calls("allocate_shared_port", &["new", "format_port_label"]);
    }
    if let Some(&spec) = TYPESTATE_SPECS.iter().find(|s| s.file_name == file_name) {
        return DrillContract::sealed_typestate_with_witness(spec);
    }
    panic!("unexpected drill file name: {file_name}");
}

fn build_drill_suite() -> DrillSuite {
    DrillSuite::new("ex_20", env!("CARGO_MANIFEST_DIR"))
        .add_lib_drills_with_contracts(drills_self_checks::probes::DRILL_SPECS, drill_contract)
        .with_source_guard(ex_guard_kit::contract_backed_source_guard)
        .expect_external_compile_fails(drills_self_checks::probes::EXTERNAL_COMPILE_FAIL_PROBES)
        .forbid_trait_compile_fail(
            "01_cgnat_private_pool.rs",
            "cgnat::SharedPort",
            DEFAULT_TRAIT_PATH,
        )
        .forbid_linear_traits_compile_fail(
            "02_bgp_rpki_typestate.rs",
            &[
                "bgp::RoaPermit",
                "bgp::BgpRoute<bgp::Unverified>",
                "bgp::BgpRoute<bgp::RoaVerified>",
            ],
        )
        .forbid_linear_traits_compile_fail(
            "03_quic_zero_rtt_typestate.rs",
            &[
                "quic::AntiReplayToken",
                "quic::ZeroRttRequest<quic::Unchecked>",
                "quic::ZeroRttRequest<quic::ReplayChecked>",
            ],
        )
        .forbid_linear_traits_compile_fail(
            "04_wireguard_cryptokey_typestate.rs",
            &[
                "wireguard::HandshakeProof",
                "wireguard::WgSession<wireguard::Unauthenticated>",
                "wireguard::WgSession<wireguard::Authenticated>",
            ],
        )
        .forbid_linear_traits_compile_fail(
            "05_zero_trust_access_typestate.rs",
            &[
                "access::AccessProof",
                "access::AccessRequest<access::Unverified>",
                "access::AccessRequest<access::Verified>",
            ],
        )
        .forbid_linear_traits_compile_fail(
            "06_s3_presigned_typestate.rs",
            &[
                "s3_sigv4::SigV4Grant",
                "s3_sigv4::S3ObjectReq<s3_sigv4::Unsigned>",
                "s3_sigv4::S3ObjectReq<s3_sigv4::Authorized>",
            ],
        )
}

#[test]
fn drills_compile_and_pass() {
    build_drill_suite().run();
}

#[test]
fn drill_harness_self_checks() {
    let suite = build_drill_suite();
    let cases = drills_self_checks::negative_ast_cases();
    let case_refs: Vec<_> = cases
        .iter()
        .map(|(file, desc, src)| (*file, *desc, src.as_ref()))
        .collect();
    suite.assert_contract_self_checks(&case_refs);
    suite.assert_contract_bypasses(&drills_self_checks::mutator_bypass_cases());
    drills_self_checks::assert_extra_self_checks();
    // Verify the learner's drills after self-checks so unsolved starters still fail-closed (0 passed).
    suite.run();
}
