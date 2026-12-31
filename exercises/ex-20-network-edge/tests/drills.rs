#![forbid(unsafe_code)]

mod drills_self_checks;

use drills_self_checks::fixtures::{
    DRILL01_DRIVER, DRILL01_PRIVATE_CTOR_PROBE, DRILL02_DRIVER, DRILL02_INVALID_TRANSITION_PROBE,
    DRILL02_PRIVATE_FIELD_PROBE, DRILL02_PRIVATE_PERMIT_PROBE, DRILL02_SEALED_TRAIT_PROBE,
    DRILL02_TRANSITION_USE_AFTER_MOVE_PROBE, DRILL02_USE_AFTER_MOVE_PROBE, DRILL03_DRIVER,
    DRILL03_INVALID_TRANSITION_PROBE, DRILL03_PRIVATE_FIELD_PROBE, DRILL03_PRIVATE_TOKEN_PROBE,
    DRILL03_SEALED_TRAIT_PROBE, DRILL03_TRANSITION_USE_AFTER_MOVE_PROBE,
    DRILL03_USE_AFTER_MOVE_PROBE, DRILL04_DRIVER, DRILL04_INVALID_TRANSITION_PROBE,
    DRILL04_PRIVATE_FIELD_PROBE, DRILL04_PRIVATE_PROOF_PROBE, DRILL04_SEALED_TRAIT_PROBE,
    DRILL04_TRANSITION_USE_AFTER_MOVE_PROBE, DRILL04_USE_AFTER_MOVE_PROBE, DRILL05_DRIVER,
    DRILL05_INVALID_TRANSITION_PROBE, DRILL05_PRIVATE_FIELD_PROBE, DRILL05_PRIVATE_PROOF_PROBE,
    DRILL05_SEALED_TRAIT_PROBE, DRILL05_TRANSITION_USE_AFTER_MOVE_PROBE,
    DRILL05_USE_AFTER_MOVE_PROBE, DRILL06_DRIVER, DRILL06_INVALID_TRANSITION_PROBE,
    DRILL06_PRIVATE_FIELD_PROBE, DRILL06_PRIVATE_GRANT_PROBE, DRILL06_SEALED_TRAIT_PROBE,
    DRILL06_TRANSITION_USE_AFTER_MOVE_PROBE, DRILL06_USE_AFTER_MOVE_PROBE,
};
use ex_guard_kit::{DrillContract, DrillSuite};

pub(crate) fn drill_contract(file_name: &'static str) -> DrillContract {
    match file_name {
        "01_cgnat_private_pool.rs" => DrillContract::new("01_cgnat_private_pool.rs")
            .require_inner_attr("#![forbid(unsafe_code)]")
            .require_all_fields_private("SharedPort", &["0"])
            .require_encapsulated_in_mod("SharedPort")
            .forbid_trait_on_type("SharedPort", "Default")
            .require_fn_calls("allocate_shared_port", &["new", "format_port_label"]),
        "02_bgp_rpki_typestate.rs" => DrillContract::new("02_bgp_rpki_typestate.rs")
            .sealed_typestate(
                &["Unverified", "RoaVerified"],
                Some(("RouteStage", "sealed::Sealed")),
                "BgpRoute",
                &["asn", "prefix_len", "_stage"],
                true,
            )
            .require_inner_attr("#![forbid(unsafe_code)]")
            .require_all_fields_private("RoaPermit", &["0"])
            .require_encapsulated_in_mod("RoaPermit")
            .forbid_trait_on_type("RoaPermit", "Copy")
            .forbid_trait_on_type("RoaPermit", "Clone")
            .forbid_trait_on_type("RoaPermit", "Default")
            .forbid_trait_on_type("BgpRoute", "Copy")
            .forbid_trait_on_type("BgpRoute", "Clone")
            .forbid_trait_on_type("BgpRoute", "Default")
            .require_owned_self_receiver("verify_rpki")
            .require_fn_calls(
                "announce_prefix",
                &["issue_roa_permit", "draft", "verify_rpki", "advertise"],
            ),
        "03_quic_zero_rtt_typestate.rs" => DrillContract::new("03_quic_zero_rtt_typestate.rs")
            .sealed_typestate(
                &["Unchecked", "ReplayChecked"],
                Some(("RequestStage", "sealed::Sealed")),
                "ZeroRttRequest",
                &["stream_id", "_stage"],
                true,
            )
            .require_inner_attr("#![forbid(unsafe_code)]")
            .require_all_fields_private("AntiReplayToken", &["0"])
            .require_encapsulated_in_mod("AntiReplayToken")
            .forbid_trait_on_type("AntiReplayToken", "Copy")
            .forbid_trait_on_type("AntiReplayToken", "Clone")
            .forbid_trait_on_type("AntiReplayToken", "Default")
            .forbid_trait_on_type("ZeroRttRequest", "Copy")
            .forbid_trait_on_type("ZeroRttRequest", "Clone")
            .forbid_trait_on_type("ZeroRttRequest", "Default")
            .require_owned_self_receiver("verify_replay")
            .require_fn_calls(
                "dispatch_zero_rtt",
                &[
                    "issue_anti_replay_token",
                    "incoming",
                    "verify_replay",
                    "dispatch",
                ],
            ),
        "04_wireguard_cryptokey_typestate.rs" => {
            DrillContract::new("04_wireguard_cryptokey_typestate.rs")
                .sealed_typestate(
                    &["Unauthenticated", "Authenticated"],
                    Some(("SessionStage", "sealed::Sealed")),
                    "WgSession",
                    &["peer_id", "_stage"],
                    true,
                )
                .require_inner_attr("#![forbid(unsafe_code)]")
                .require_all_fields_private("HandshakeProof", &["0"])
                .require_encapsulated_in_mod("HandshakeProof")
                .forbid_trait_on_type("HandshakeProof", "Copy")
                .forbid_trait_on_type("HandshakeProof", "Clone")
                .forbid_trait_on_type("HandshakeProof", "Default")
                .forbid_trait_on_type("WgSession", "Copy")
                .forbid_trait_on_type("WgSession", "Clone")
                .forbid_trait_on_type("WgSession", "Default")
                .require_owned_self_receiver("authenticate")
                .require_fn_calls(
                    "forward_tunnel_packet",
                    &[
                        "verify_noise_handshake",
                        "new_peer",
                        "authenticate",
                        "forward",
                    ],
                )
        }
        "05_zero_trust_access_typestate.rs" => {
            DrillContract::new("05_zero_trust_access_typestate.rs")
                .sealed_typestate(
                    &["Unverified", "Verified"],
                    Some(("AccessStage", "sealed::Sealed")),
                    "AccessRequest",
                    &["app_id", "_stage"],
                    true,
                )
                .require_inner_attr("#![forbid(unsafe_code)]")
                .require_all_fields_private("AccessProof", &["0"])
                .require_encapsulated_in_mod("AccessProof")
                .forbid_trait_on_type("AccessProof", "Copy")
                .forbid_trait_on_type("AccessProof", "Clone")
                .forbid_trait_on_type("AccessProof", "Default")
                .forbid_trait_on_type("AccessRequest", "Copy")
                .forbid_trait_on_type("AccessRequest", "Clone")
                .forbid_trait_on_type("AccessRequest", "Default")
                .require_owned_self_receiver("verify_access")
                .require_fn_calls(
                    "proxy_private_app",
                    &[
                        "verify_identity_and_posture",
                        "incoming",
                        "verify_access",
                        "forward_to_app",
                    ],
                )
        }
        "06_s3_presigned_typestate.rs" => DrillContract::new("06_s3_presigned_typestate.rs")
            .sealed_typestate(
                &["Unsigned", "Authorized"],
                Some(("SignStage", "sealed::Sealed")),
                "S3ObjectReq",
                &["object_id", "_stage"],
                true,
            )
            .require_inner_attr("#![forbid(unsafe_code)]")
            .require_all_fields_private("SigV4Grant", &["0"])
            .require_encapsulated_in_mod("SigV4Grant")
            .forbid_trait_on_type("SigV4Grant", "Copy")
            .forbid_trait_on_type("SigV4Grant", "Clone")
            .forbid_trait_on_type("SigV4Grant", "Default")
            .forbid_trait_on_type("S3ObjectReq", "Copy")
            .forbid_trait_on_type("S3ObjectReq", "Clone")
            .forbid_trait_on_type("S3ObjectReq", "Default")
            .require_owned_self_receiver("authorize")
            .require_fn_calls(
                "serve_presigned_object",
                &["verify_sigv4", "open", "authorize", "stream_object"],
            ),
        other => panic!("unexpected drill file name: {other}"),
    }
}

const DEFAULT_TRAIT: &str = "::core::default::Default";

fn add_wave1_probes(suite: DrillSuite) -> DrillSuite {
    suite
        .expect_external_compile_fail(
            "01_cgnat_private_pool.rs",
            "E0603",
            "SharedPort",
            DRILL01_PRIVATE_CTOR_PROBE,
            "انتهاك بوابة الشاهد الخاص: تمكّن السائق الخارجي من بناء `cgnat::SharedPort` مباشرةً.",
        )
        .forbid_trait_compile_fail(
            "01_cgnat_private_pool.rs",
            "cgnat::SharedPort",
            DEFAULT_TRAIT,
        )
        .expect_external_compile_fail(
            "02_bgp_rpki_typestate.rs",
            "E0599",
            "advertise",
            DRILL02_INVALID_TRANSITION_PROBE,
            "انتهاك انتقال الحالة: تمكّن السائق الخارجي من إعلان مسار `BgpRoute<Unverified>` قبل `verify_rpki`.",
        )
        .expect_external_compile_fail(
            "02_bgp_rpki_typestate.rs",
            "E0603",
            "RoaPermit",
            DRILL02_PRIVATE_PERMIT_PROBE,
            "انتهاك تصريح ROA المختوم: تمكّن السائق الخارجي من بناء `bgp::RoaPermit(())` مباشرةً.",
        )
        .expect_external_compile_fail(
            "02_bgp_rpki_typestate.rs",
            "E0451",
            "asn",
            DRILL02_PRIVATE_FIELD_PROBE,
            "انتهاك خصوصية الحقول: تمكّن السائق الخارجي من بناء `bgp::BgpRoute` مباشرةً.",
        )
        .expect_external_compile_fail(
            "02_bgp_rpki_typestate.rs",
            "E0277",
            "Sealed",
            DRILL02_SEALED_TRAIT_PROBE,
            "انتهاك ختم السمة: تمكّن السائق الخارجي من تطبيق `RouteStage` على نوع خارجي.",
        )
        .expect_external_compile_fail(
            "02_bgp_rpki_typestate.rs",
            "E0382",
            "advertise",
            DRILL02_USE_AFTER_MOVE_PROBE,
            "انتهاك الاستهلاك الخطّي: تمكّن السائق الخارجي من استدعاء `advertise` مرتين على `BgpRoute<RoaVerified>`.",
        )
        .expect_external_compile_fail(
            "02_bgp_rpki_typestate.rs",
            "E0382",
            "verify_rpki",
            DRILL02_TRANSITION_USE_AFTER_MOVE_PROBE,
            "انتهاك الاستهلاك الخطّي للانتقال: تمكّن السائق الخارجي من استدعاء `verify_rpki` مرتين على `BgpRoute<Unverified>`.",
        )
        .forbid_trait_compile_fail("02_bgp_rpki_typestate.rs", "bgp::RoaPermit", "Copy")
        .forbid_trait_compile_fail("02_bgp_rpki_typestate.rs", "bgp::RoaPermit", "Clone")
        .forbid_trait_compile_fail(
            "02_bgp_rpki_typestate.rs",
            "bgp::RoaPermit",
            DEFAULT_TRAIT,
        )
        .forbid_trait_compile_fail(
            "02_bgp_rpki_typestate.rs",
            "bgp::BgpRoute<bgp::RoaVerified>",
            "Copy",
        )
        .forbid_trait_compile_fail(
            "02_bgp_rpki_typestate.rs",
            "bgp::BgpRoute<bgp::RoaVerified>",
            "Clone",
        )
        .forbid_trait_compile_fail(
            "02_bgp_rpki_typestate.rs",
            "bgp::BgpRoute<bgp::RoaVerified>",
            DEFAULT_TRAIT,
        )
}

fn add_wave2_probes(suite: DrillSuite) -> DrillSuite {
    suite
        .expect_external_compile_fail(
            "03_quic_zero_rtt_typestate.rs",
            "E0599",
            "dispatch",
            DRILL03_INVALID_TRANSITION_PROBE,
            "انتهاك انتقال الحالة: تمكّن السائق الخارجي من تمرير `ZeroRttRequest<Unchecked>` قبل `verify_replay`.",
        )
        .expect_external_compile_fail(
            "03_quic_zero_rtt_typestate.rs",
            "E0603",
            "AntiReplayToken",
            DRILL03_PRIVATE_TOKEN_PROBE,
            "انتهاك تصريح 0-RTT المختوم: تمكّن السائق الخارجي من بناء `quic::AntiReplayToken(())` مباشرةً.",
        )
        .expect_external_compile_fail(
            "03_quic_zero_rtt_typestate.rs",
            "E0451",
            "stream_id",
            DRILL03_PRIVATE_FIELD_PROBE,
            "انتهاك خصوصية الحقول: تمكّن السائق الخارجي من بناء `quic::ZeroRttRequest` مباشرةً.",
        )
        .expect_external_compile_fail(
            "03_quic_zero_rtt_typestate.rs",
            "E0277",
            "Sealed",
            DRILL03_SEALED_TRAIT_PROBE,
            "انتهاك ختم السمة: تمكّن السائق الخارجي من تطبيق `RequestStage` على نوع خارجي.",
        )
        .expect_external_compile_fail(
            "03_quic_zero_rtt_typestate.rs",
            "E0382",
            "dispatch",
            DRILL03_USE_AFTER_MOVE_PROBE,
            "انتهاك الاستهلاك الخطّي: تمكّن السائق الخارجي من استدعاء `dispatch` مرتين على `ZeroRttRequest<ReplayChecked>`.",
        )
        .expect_external_compile_fail(
            "03_quic_zero_rtt_typestate.rs",
            "E0382",
            "verify_replay",
            DRILL03_TRANSITION_USE_AFTER_MOVE_PROBE,
            "انتهاك الاستهلاك الخطّي للانتقال: تمكّن السائق الخارجي من استدعاء `verify_replay` مرتين على `ZeroRttRequest<Unchecked>`.",
        )
        .forbid_trait_compile_fail("03_quic_zero_rtt_typestate.rs", "quic::AntiReplayToken", "Copy")
        .forbid_trait_compile_fail(
            "03_quic_zero_rtt_typestate.rs",
            "quic::AntiReplayToken",
            "Clone",
        )
        .forbid_trait_compile_fail(
            "03_quic_zero_rtt_typestate.rs",
            "quic::AntiReplayToken",
            DEFAULT_TRAIT,
        )
        .forbid_trait_compile_fail(
            "03_quic_zero_rtt_typestate.rs",
            "quic::ZeroRttRequest<quic::ReplayChecked>",
            "Copy",
        )
        .forbid_trait_compile_fail(
            "03_quic_zero_rtt_typestate.rs",
            "quic::ZeroRttRequest<quic::ReplayChecked>",
            "Clone",
        )
        .forbid_trait_compile_fail(
            "03_quic_zero_rtt_typestate.rs",
            "quic::ZeroRttRequest<quic::ReplayChecked>",
            DEFAULT_TRAIT,
        )
        .expect_external_compile_fail(
            "04_wireguard_cryptokey_typestate.rs",
            "E0599",
            "forward",
            DRILL04_INVALID_TRANSITION_PROBE,
            "انتهاك انتقال الحالة: تمكّن السائق الخارجي من تمرير حزمة `WgSession<Unauthenticated>` قبل `authenticate`.",
        )
        .expect_external_compile_fail(
            "04_wireguard_cryptokey_typestate.rs",
            "E0603",
            "HandshakeProof",
            DRILL04_PRIVATE_PROOF_PROBE,
            "انتهاك إثبات مصافحة WireGuard: تمكّن السائق الخارجي من بناء `wireguard::HandshakeProof(())` مباشرةً.",
        )
        .expect_external_compile_fail(
            "04_wireguard_cryptokey_typestate.rs",
            "E0451",
            "peer_id",
            DRILL04_PRIVATE_FIELD_PROBE,
            "انتهاك خصوصية الحقول: تمكّن السائق الخارجي من بناء `wireguard::WgSession` مباشرةً.",
        )
        .expect_external_compile_fail(
            "04_wireguard_cryptokey_typestate.rs",
            "E0277",
            "Sealed",
            DRILL04_SEALED_TRAIT_PROBE,
            "انتهاك ختم السمة: تمكّن السائق الخارجي من تطبيق `SessionStage` على نوع خارجي.",
        )
        .expect_external_compile_fail(
            "04_wireguard_cryptokey_typestate.rs",
            "E0382",
            "forward",
            DRILL04_USE_AFTER_MOVE_PROBE,
            "انتهاك الاستهلاك الخطّي: تمكّن السائق الخارجي من استدعاء `forward` مرتين على `WgSession<Authenticated>`.",
        )
        .expect_external_compile_fail(
            "04_wireguard_cryptokey_typestate.rs",
            "E0382",
            "authenticate",
            DRILL04_TRANSITION_USE_AFTER_MOVE_PROBE,
            "انتهاك الاستهلاك الخطّي للانتقال: تمكّن السائق الخارجي من استدعاء `authenticate` مرتين على `WgSession<Unauthenticated>`.",
        )
        .forbid_trait_compile_fail(
            "04_wireguard_cryptokey_typestate.rs",
            "wireguard::HandshakeProof",
            "Copy",
        )
        .forbid_trait_compile_fail(
            "04_wireguard_cryptokey_typestate.rs",
            "wireguard::HandshakeProof",
            "Clone",
        )
        .forbid_trait_compile_fail(
            "04_wireguard_cryptokey_typestate.rs",
            "wireguard::HandshakeProof",
            DEFAULT_TRAIT,
        )
        .forbid_trait_compile_fail(
            "04_wireguard_cryptokey_typestate.rs",
            "wireguard::WgSession<wireguard::Authenticated>",
            "Copy",
        )
        .forbid_trait_compile_fail(
            "04_wireguard_cryptokey_typestate.rs",
            "wireguard::WgSession<wireguard::Authenticated>",
            "Clone",
        )
        .forbid_trait_compile_fail(
            "04_wireguard_cryptokey_typestate.rs",
            "wireguard::WgSession<wireguard::Authenticated>",
            DEFAULT_TRAIT,
        )
}

fn add_wave3_probes(suite: DrillSuite) -> DrillSuite {
    suite
        .expect_external_compile_fail(
            "05_zero_trust_access_typestate.rs",
            "E0599",
            "forward_to_app",
            DRILL05_INVALID_TRANSITION_PROBE,
            "انتهاك انتقال الحالة: تمكّن السائق الخارجي من تمرير `AccessRequest<Unverified>` قبل `verify_access`.",
        )
        .expect_external_compile_fail(
            "05_zero_trust_access_typestate.rs",
            "E0603",
            "AccessProof",
            DRILL05_PRIVATE_PROOF_PROBE,
            "انتهاك إثبات الثقة الصفرية: تمكّن السائق الخارجي من بناء `access::AccessProof(())` مباشرةً.",
        )
        .expect_external_compile_fail(
            "05_zero_trust_access_typestate.rs",
            "E0451",
            "app_id",
            DRILL05_PRIVATE_FIELD_PROBE,
            "انتهاك خصوصية الحقول: تمكّن السائق الخارجي من بناء `access::AccessRequest` مباشرةً.",
        )
        .expect_external_compile_fail(
            "05_zero_trust_access_typestate.rs",
            "E0277",
            "Sealed",
            DRILL05_SEALED_TRAIT_PROBE,
            "انتهاك ختم السمة: تمكّن السائق الخارجي من تطبيق `AccessStage` على نوع خارجي.",
        )
        .expect_external_compile_fail(
            "05_zero_trust_access_typestate.rs",
            "E0382",
            "forward_to_app",
            DRILL05_USE_AFTER_MOVE_PROBE,
            "انتهاك الاستهلاك الخطّي: تمكّن السائق الخارجي من استدعاء `forward_to_app` مرتين على `AccessRequest<Verified>`.",
        )
        .expect_external_compile_fail(
            "05_zero_trust_access_typestate.rs",
            "E0382",
            "verify_access",
            DRILL05_TRANSITION_USE_AFTER_MOVE_PROBE,
            "انتهاك الاستهلاك الخطّي للانتقال: تمكّن السائق الخارجي من استدعاء `verify_access` مرتين على `AccessRequest<Unverified>`.",
        )
        .forbid_trait_compile_fail(
            "05_zero_trust_access_typestate.rs",
            "access::AccessProof",
            "Copy",
        )
        .forbid_trait_compile_fail(
            "05_zero_trust_access_typestate.rs",
            "access::AccessProof",
            "Clone",
        )
        .forbid_trait_compile_fail(
            "05_zero_trust_access_typestate.rs",
            "access::AccessProof",
            DEFAULT_TRAIT,
        )
        .forbid_trait_compile_fail(
            "05_zero_trust_access_typestate.rs",
            "access::AccessRequest<access::Verified>",
            "Copy",
        )
        .forbid_trait_compile_fail(
            "05_zero_trust_access_typestate.rs",
            "access::AccessRequest<access::Verified>",
            "Clone",
        )
        .forbid_trait_compile_fail(
            "05_zero_trust_access_typestate.rs",
            "access::AccessRequest<access::Verified>",
            DEFAULT_TRAIT,
        )
        .expect_external_compile_fail(
            "06_s3_presigned_typestate.rs",
            "E0599",
            "stream_object",
            DRILL06_INVALID_TRANSITION_PROBE,
            "انتهاك انتقال الحالة: تمكّن السائق الخارجي من بث `S3ObjectReq<Unsigned>` قبل `authorize`.",
        )
        .expect_external_compile_fail(
            "06_s3_presigned_typestate.rs",
            "E0603",
            "SigV4Grant",
            DRILL06_PRIVATE_GRANT_PROBE,
            "انتهاك تصريح SigV4 المختوم: تمكّن السائق الخارجي من بناء `s3_sigv4::SigV4Grant(())` مباشرةً.",
        )
        .expect_external_compile_fail(
            "06_s3_presigned_typestate.rs",
            "E0451",
            "object_id",
            DRILL06_PRIVATE_FIELD_PROBE,
            "انتهاك خصوصية الحقول: تمكّن السائق الخارجي من بناء `s3_sigv4::S3ObjectReq` مباشرةً.",
        )
        .expect_external_compile_fail(
            "06_s3_presigned_typestate.rs",
            "E0277",
            "Sealed",
            DRILL06_SEALED_TRAIT_PROBE,
            "انتهاك ختم السمة: تمكّن السائق الخارجي من تطبيق `SignStage` على نوع خارجي.",
        )
        .expect_external_compile_fail(
            "06_s3_presigned_typestate.rs",
            "E0382",
            "stream_object",
            DRILL06_USE_AFTER_MOVE_PROBE,
            "انتهاك الاستهلاك الخطّي: تمكّن السائق الخارجي من استدعاء `stream_object` مرتين على `S3ObjectReq<Authorized>`.",
        )
        .expect_external_compile_fail(
            "06_s3_presigned_typestate.rs",
            "E0382",
            "authorize",
            DRILL06_TRANSITION_USE_AFTER_MOVE_PROBE,
            "انتهاك الاستهلاك الخطّي للانتقال: تمكّن السائق الخارجي من استدعاء `authorize` مرتين على `S3ObjectReq<Unsigned>`.",
        )
        .forbid_trait_compile_fail(
            "06_s3_presigned_typestate.rs",
            "s3_sigv4::SigV4Grant",
            "Copy",
        )
        .forbid_trait_compile_fail(
            "06_s3_presigned_typestate.rs",
            "s3_sigv4::SigV4Grant",
            "Clone",
        )
        .forbid_trait_compile_fail(
            "06_s3_presigned_typestate.rs",
            "s3_sigv4::SigV4Grant",
            DEFAULT_TRAIT,
        )
        .forbid_trait_compile_fail(
            "06_s3_presigned_typestate.rs",
            "s3_sigv4::S3ObjectReq<s3_sigv4::Authorized>",
            "Copy",
        )
        .forbid_trait_compile_fail(
            "06_s3_presigned_typestate.rs",
            "s3_sigv4::S3ObjectReq<s3_sigv4::Authorized>",
            "Clone",
        )
        .forbid_trait_compile_fail(
            "06_s3_presigned_typestate.rs",
            "s3_sigv4::S3ObjectReq<s3_sigv4::Authorized>",
            DEFAULT_TRAIT,
        )
}

fn build_drill_suite() -> DrillSuite {
    let suite = DrillSuite::new("ex_20", env!("CARGO_MANIFEST_DIR"))
        .add_lib_with_driver_contract(
            drill_contract("01_cgnat_private_pool.rs"),
            "drill",
            true,
            DRILL01_DRIVER,
        )
        .add_lib_with_driver_contract(
            drill_contract("02_bgp_rpki_typestate.rs"),
            "drill",
            true,
            DRILL02_DRIVER,
        )
        .add_lib_with_driver_contract(
            drill_contract("03_quic_zero_rtt_typestate.rs"),
            "drill",
            true,
            DRILL03_DRIVER,
        )
        .add_lib_with_driver_contract(
            drill_contract("04_wireguard_cryptokey_typestate.rs"),
            "drill",
            true,
            DRILL04_DRIVER,
        )
        .add_lib_with_driver_contract(
            drill_contract("05_zero_trust_access_typestate.rs"),
            "drill",
            true,
            DRILL05_DRIVER,
        )
        .add_lib_with_driver_contract(
            drill_contract("06_s3_presigned_typestate.rs"),
            "drill",
            true,
            DRILL06_DRIVER,
        )
        .with_source_guard(ex_guard_kit::contract_backed_source_guard);

    add_wave3_probes(add_wave2_probes(add_wave1_probes(suite)))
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
