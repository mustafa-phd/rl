#![forbid(unsafe_code)]

use ex_guard_kit::{DrillContract, DrillSuite};

const DRILL01_DRIVER: &str = r#"
extern crate drill;
use drill::{allocate_shared_port, cgnat, format_port_label};

fn main() {
    assert_eq!(cgnat::SharedPort::new(80), None);
    assert_eq!(allocate_shared_port(80), None);
    assert_eq!(allocate_shared_port(40_000), Some(40_000));

    let p = cgnat::SharedPort::new(50_000).expect("valid dynamic port");
    assert_eq!(format_port_label(p), 50_000);
}
"#;

const DRILL02_DRIVER: &str = r#"
extern crate drill;
use drill::{announce_prefix, bgp};

fn main() {
    assert_eq!(core::mem::size_of::<bgp::RoaPermit>(), 0);
    assert_eq!(announce_prefix(64_512, 24, false), None);
    assert_eq!(announce_prefix(64_512, 24, true), Some((64_512, 24)));
}
"#;

const DRILL01_PRIVATE_CTOR_PROBE: &str = r#"
extern crate drill;

fn main() {
    let _forged = drill::cgnat::SharedPort(80);
}
"#;

const DRILL02_INVALID_TRANSITION_PROBE: &str = r#"
extern crate drill;

fn main() {
    let route = drill::bgp::BgpRoute::draft(64_512, 24);
    let _ = route.advertise();
}
"#;

const DRILL02_PRIVATE_PERMIT_PROBE: &str = r#"
extern crate drill;

fn main() {
    let _forged = drill::bgp::RoaPermit(());
}
"#;

const DRILL03_DRIVER: &str = r#"
extern crate drill;
use drill::{dispatch_zero_rtt, quic};

fn main() {
    assert_eq!(core::mem::size_of::<quic::AntiReplayToken>(), 0);
    assert_eq!(dispatch_zero_rtt(4, false, true), None);
    assert_eq!(dispatch_zero_rtt(4, true, false), None);
    assert_eq!(dispatch_zero_rtt(4, true, true), Some(4));
}
"#;

const DRILL03_INVALID_TRANSITION_PROBE: &str = r#"
extern crate drill;

fn main() {
    let req = drill::quic::ZeroRttRequest::incoming(4);
    let _ = req.dispatch();
}
"#;

const DRILL03_PRIVATE_TOKEN_PROBE: &str = r#"
extern crate drill;

fn main() {
    let _forged = drill::quic::AntiReplayToken(());
}
"#;

const DRILL04_DRIVER: &str = r#"
extern crate drill;
use drill::{forward_tunnel_packet, wireguard};

fn main() {
    assert_eq!(core::mem::size_of::<wireguard::HandshakeProof>(), 0);
    assert_eq!(forward_tunnel_packet(7, false), None);
    assert_eq!(forward_tunnel_packet(7, true), Some(7));
}
"#;

const DRILL04_INVALID_TRANSITION_PROBE: &str = r#"
extern crate drill;

fn main() {
    let session = drill::wireguard::WgSession::new_peer(7);
    let _ = session.forward();
}
"#;

const DRILL04_PRIVATE_PROOF_PROBE: &str = r#"
extern crate drill;

fn main() {
    let _forged = drill::wireguard::HandshakeProof(());
}
"#;

const DRILL05_DRIVER: &str = r#"
extern crate drill;
use drill::{access, proxy_private_app};

fn main() {
    assert_eq!(core::mem::size_of::<access::AccessProof>(), 0);
    assert_eq!(proxy_private_app(9, false, true), None);
    assert_eq!(proxy_private_app(9, true, false), None);
    assert_eq!(proxy_private_app(9, true, true), Some(9));
}
"#;

const DRILL05_INVALID_TRANSITION_PROBE: &str = r#"
extern crate drill;

fn main() {
    let req = drill::access::AccessRequest::incoming(9);
    let _ = req.forward_to_app();
}
"#;

const DRILL05_PRIVATE_PROOF_PROBE: &str = r#"
extern crate drill;

fn main() {
    let _forged = drill::access::AccessProof(());
}
"#;

const DRILL06_DRIVER: &str = r#"
extern crate drill;
use drill::{s3_sigv4, serve_presigned_object};

fn main() {
    assert_eq!(core::mem::size_of::<s3_sigv4::SigV4Grant>(), 0);
    assert_eq!(serve_presigned_object(11, false, true), None);
    assert_eq!(serve_presigned_object(11, true, false), None);
    assert_eq!(serve_presigned_object(11, true, true), Some(11));
}
"#;

const DRILL06_INVALID_TRANSITION_PROBE: &str = r#"
extern crate drill;

fn main() {
    let req = drill::s3_sigv4::S3ObjectReq::open(11);
    let _ = req.stream_object();
}
"#;

const DRILL06_PRIVATE_GRANT_PROBE: &str = r#"
extern crate drill;

fn main() {
    let _forged = drill::s3_sigv4::SigV4Grant(());
}
"#;

fn drill_contract(file_name: &'static str) -> DrillContract {
    match file_name {
        "01_cgnat_private_pool.rs" => DrillContract::new("01_cgnat_private_pool.rs")
            .require_encapsulated_in_mod("SharedPort")
            .require_fn_calls("allocate_shared_port", &["new"]),
        "02_bgp_rpki_typestate.rs" => DrillContract::new("02_bgp_rpki_typestate.rs")
            .require_encapsulated_in_mod("RoaPermit")
            .forbid_trait_on_type("RoaPermit", "Copy")
            .forbid_trait_on_type("RoaPermit", "Clone")
            .require_fn_calls("announce_prefix", &["verify_rpki"]),
        "03_quic_zero_rtt_typestate.rs" => DrillContract::new("03_quic_zero_rtt_typestate.rs")
            .require_encapsulated_in_mod("AntiReplayToken")
            .forbid_trait_on_type("AntiReplayToken", "Copy")
            .forbid_trait_on_type("AntiReplayToken", "Clone")
            .require_fn_calls("dispatch_zero_rtt", &["verify_replay"]),
        "04_wireguard_cryptokey_typestate.rs" => {
            DrillContract::new("04_wireguard_cryptokey_typestate.rs")
                .require_encapsulated_in_mod("HandshakeProof")
                .forbid_trait_on_type("HandshakeProof", "Copy")
                .forbid_trait_on_type("HandshakeProof", "Clone")
                .require_fn_calls("forward_tunnel_packet", &["authenticate"])
        }
        "05_zero_trust_access_typestate.rs" => {
            DrillContract::new("05_zero_trust_access_typestate.rs")
                .require_encapsulated_in_mod("AccessProof")
                .forbid_trait_on_type("AccessProof", "Copy")
                .forbid_trait_on_type("AccessProof", "Clone")
                .require_fn_calls("proxy_private_app", &["verify_access"])
        }
        "06_s3_presigned_typestate.rs" => DrillContract::new("06_s3_presigned_typestate.rs")
            .require_encapsulated_in_mod("SigV4Grant")
            .forbid_trait_on_type("SigV4Grant", "Copy")
            .forbid_trait_on_type("SigV4Grant", "Clone")
            .require_fn_calls("serve_presigned_object", &["authorize"]),
        other => panic!("unexpected drill file name: {other}"),
    }
}

fn add_wave1_wave2_probes(suite: DrillSuite) -> DrillSuite {
    suite
        .expect_external_compile_fail(
            "01_cgnat_private_pool.rs",
            "E0603",
            "SharedPort",
            DRILL01_PRIVATE_CTOR_PROBE,
            "انتهاك بوابة الشاهد الخاص: تمكّن السائق الخارجي من بناء `cgnat::SharedPort` مباشرةً.",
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
        .forbid_trait_compile_fail("02_bgp_rpki_typestate.rs", "bgp::RoaPermit", "Copy")
        .forbid_trait_compile_fail("02_bgp_rpki_typestate.rs", "bgp::RoaPermit", "Clone")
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
        .forbid_trait_compile_fail("03_quic_zero_rtt_typestate.rs", "quic::AntiReplayToken", "Copy")
        .forbid_trait_compile_fail("03_quic_zero_rtt_typestate.rs", "quic::AntiReplayToken", "Clone")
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
        .forbid_trait_compile_fail("04_wireguard_cryptokey_typestate.rs", "wireguard::HandshakeProof", "Copy")
        .forbid_trait_compile_fail("04_wireguard_cryptokey_typestate.rs", "wireguard::HandshakeProof", "Clone")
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
        .forbid_trait_compile_fail("05_zero_trust_access_typestate.rs", "access::AccessProof", "Copy")
        .forbid_trait_compile_fail("05_zero_trust_access_typestate.rs", "access::AccessProof", "Clone")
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
        .forbid_trait_compile_fail("06_s3_presigned_typestate.rs", "s3_sigv4::SigV4Grant", "Copy")
        .forbid_trait_compile_fail("06_s3_presigned_typestate.rs", "s3_sigv4::SigV4Grant", "Clone")
}

#[test]
fn drills_compile_and_pass() {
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

    let suite = add_wave3_probes(add_wave1_wave2_probes(suite));

    let negative_cases = [
        (
            "01_cgnat_private_pool.rs",
            "exposing SharedPort field publicly must be rejected",
            "pub mod cgnat { pub struct SharedPort(pub u16); }\npub fn allocate_shared_port(_p: u16) -> Option<u16> { todo!() }",
        ),
        (
            "02_bgp_rpki_typestate.rs",
            "deriving Copy on RoaPermit must be rejected",
            "pub mod bgp { #[derive(Copy, Clone)] pub struct RoaPermit(()); }\npub fn announce_prefix(_a: u32, _p: u8, _v: bool) -> Option<(u32, u8)> { todo!() }",
        ),
        (
            "03_quic_zero_rtt_typestate.rs",
            "deriving Copy on AntiReplayToken must be rejected",
            "pub mod quic { #[derive(Copy, Clone)] pub struct AntiReplayToken(()); }\npub fn dispatch_zero_rtt(_s: u64, _i: bool, _f: bool) -> Option<u64> { todo!() }",
        ),
        (
            "04_wireguard_cryptokey_typestate.rs",
            "deriving Copy on HandshakeProof must be rejected",
            "pub mod wireguard { #[derive(Copy, Clone)] pub struct HandshakeProof(()); }\npub fn forward_tunnel_packet(_p: u32, _a: bool) -> Option<u32> { todo!() }",
        ),
        (
            "05_zero_trust_access_typestate.rs",
            "deriving Copy on AccessProof must be rejected",
            "pub mod access { #[derive(Copy, Clone)] pub struct AccessProof(()); }\npub fn proxy_private_app(_a: u32, _v: bool, _h: bool) -> Option<u32> { todo!() }",
        ),
        (
            "06_s3_presigned_typestate.rs",
            "deriving Copy on SigV4Grant must be rejected",
            "pub mod s3_sigv4 { #[derive(Copy, Clone)] pub struct SigV4Grant(()); }\npub fn serve_presigned_object(_o: u64, _s: bool, _n: bool) -> Option<u64> { todo!() }",
        ),
    ];
    suite.assert_contract_self_checks(&negative_cases);
    suite.run();
}
