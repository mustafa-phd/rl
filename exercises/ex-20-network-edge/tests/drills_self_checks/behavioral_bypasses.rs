//! الاختبارات الذاتية السلوكية لرفض التطبيقات المزيفة التي تجتاز حارس `AST` في المستوى 20.

use std::path::Path;

use ex_guard_kit::DrillSuite;

use super::super::drill_contract;
use super::fixtures::{
    DRILL01_DRIVER, DRILL02_DRIVER, DRILL03_DRIVER, DRILL04_DRIVER, DRILL05_DRIVER, DRILL06_DRIVER,
};

fn assert_behavioral_bypass_rejected(
    bypass_tmp_root: &Path,
    bypass_drills: &Path,
    suite_name: &str,
    file_name: &'static str,
    driver: &'static str,
    broken_stub: &str,
    failure_msg: &str,
) {
    assert!(
        drill_contract(file_name).verify(broken_stub).is_ok(),
        "يجب أن يجتاز التجاوز السلوكي `{file_name}` حارس AST قبل اختباره أمام المشغّل الخارجي"
    );
    std::fs::write(bypass_drills.join(file_name), broken_stub).expect("write broken bypass stub");
    let errs = DrillSuite::new(suite_name, bypass_tmp_root)
        .add_lib_with_driver_contract(drill_contract(file_name), "drill", true, driver)
        .with_source_guard(ex_guard_kit::contract_backed_source_guard)
        .run_collecting_errors();
    assert!(!errs.is_empty(), "{failure_msg}");
}

pub(super) fn assert_all() {
    let bypass_tmp = ex_guard_kit::drills::TempDirGuard::new("ex_20_behavioral_bypass");
    let bypass_drills = bypass_tmp.path().join("drills");
    std::fs::create_dir_all(&bypass_drills).expect("create temp drills dir");

    assert_drill01_02(bypass_tmp.path(), &bypass_drills);
    assert_drill03_04(bypass_tmp.path(), &bypass_drills);
    assert_drill05_06(bypass_tmp.path(), &bypass_drills);
}

fn assert_drill01_02(bypass_tmp_root: &Path, bypass_drills: &Path) {
    let bypass_drill01_stub = concat!(
        "#![crate_type = \"lib\"]\n",
        "#![forbid(unsafe_code)]\n",
        "pub mod cgnat {\n",
        "    #[derive(Debug, Clone, Copy, PartialEq, Eq)]\n",
        "    pub struct SharedPort(u16);\n",
        "    impl SharedPort {\n",
        "        pub const fn new(_port: u16) -> Option<Self> { todo!() }\n",
        "        pub const fn value(self) -> u16 { let _ = self.0; todo!() }\n",
        "    }\n",
        "}\n",
        "pub fn format_port_label(_port: cgnat::SharedPort) -> u16 { todo!() }\n",
        "pub fn allocate_shared_port(_port: u16) -> Option<u16> {\n",
        "    if let Some(dummy) = cgnat::SharedPort::new(0) {\n",
        "        let _ = format_port_label(dummy);\n",
        "    }\n",
        "    todo!()\n",
        "}\n",
    );
    assert_behavioral_bypass_rejected(
        bypass_tmp_root,
        bypass_drills,
        "ex_20_bypass_01",
        "01_cgnat_private_pool.rs",
        DRILL01_DRIVER,
        bypass_drill01_stub,
        "يجب أن يرفض المشغّل الخارجي التطبيق المعطوب في التدريب 01",
    );

    let bypass_drill02_stub = concat!(
        "#![crate_type = \"lib\"]\n",
        "#![forbid(unsafe_code)]\n",
        "pub mod bgp {\n",
        "    use core::marker::PhantomData;\n",
        "    mod sealed { pub trait Sealed {} }\n",
        "    pub trait RouteStage: sealed::Sealed {}\n",
        "    pub struct Unverified(());\n",
        "    pub struct RoaVerified(());\n",
        "    impl sealed::Sealed for Unverified {}\n",
        "    impl sealed::Sealed for RoaVerified {}\n",
        "    impl RouteStage for Unverified {}\n",
        "    impl RouteStage for RoaVerified {}\n",
        "    pub struct RoaPermit(());\n",
        "    pub fn issue_roa_permit(_valid: bool) -> Option<RoaPermit> { todo!() }\n",
        "    pub struct BgpRoute<S: RouteStage> {\n",
        "        asn: u32,\n",
        "        prefix_len: u8,\n",
        "        _stage: PhantomData<fn() -> S>,\n",
        "    }\n",
        "    impl BgpRoute<Unverified> {\n",
        "        pub const fn draft(_asn: u32, _prefix_len: u8) -> Self { todo!() }\n",
        "        pub fn verify_rpki(self, permit: RoaPermit) -> BgpRoute<RoaVerified> {\n",
        "            let _ = (self.asn, self.prefix_len, permit.0);\n",
        "            todo!()\n",
        "        }\n",
        "    }\n",
        "    impl BgpRoute<RoaVerified> {\n",
        "        pub const fn advertise(self) -> (u32, u8) {\n",
        "            let _ = (self.asn, self.prefix_len);\n",
        "            todo!()\n",
        "        }\n",
        "    }\n",
        "}\n",
        "pub fn announce_prefix(_asn: u32, _prefix_len: u8, _roa_valid: bool) -> Option<(u32, u8)> {\n",
        "    if let Some(dummy_permit) = bgp::issue_roa_permit(false) {\n",
        "        let dummy_route = bgp::BgpRoute::draft(0, 0);\n",
        "        let dummy_verified = dummy_route.verify_rpki(dummy_permit);\n",
        "        let _ = dummy_verified.advertise();\n",
        "    }\n",
        "    todo!()\n",
        "}\n",
    );
    assert_behavioral_bypass_rejected(
        bypass_tmp_root,
        bypass_drills,
        "ex_20_bypass_02",
        "02_bgp_rpki_typestate.rs",
        DRILL02_DRIVER,
        bypass_drill02_stub,
        "يجب أن يرفض المشغّل الخارجي التطبيق المعطوب في التدريب 02",
    );
}

fn assert_drill03_04(bypass_tmp_root: &Path, bypass_drills: &Path) {
    let bypass_drill03_stub = concat!(
        "#![crate_type = \"lib\"]\n",
        "#![forbid(unsafe_code)]\n",
        "pub mod quic {\n",
        "    use core::marker::PhantomData;\n",
        "    mod sealed { pub trait Sealed {} }\n",
        "    pub trait RequestStage: sealed::Sealed {}\n",
        "    pub struct Unchecked(());\n",
        "    pub struct ReplayChecked(());\n",
        "    impl sealed::Sealed for Unchecked {}\n",
        "    impl sealed::Sealed for ReplayChecked {}\n",
        "    impl RequestStage for Unchecked {}\n",
        "    impl RequestStage for ReplayChecked {}\n",
        "    pub struct AntiReplayToken(());\n",
        "    pub fn issue_anti_replay_token(_idempotent: bool, _fresh: bool) -> Option<AntiReplayToken> {\n",
        "        todo!()\n",
        "    }\n",
        "    pub struct ZeroRttRequest<S: RequestStage> {\n",
        "        stream_id: u64,\n",
        "        _stage: PhantomData<fn() -> S>,\n",
        "    }\n",
        "    impl ZeroRttRequest<Unchecked> {\n",
        "        pub const fn incoming(_stream_id: u64) -> Self { todo!() }\n",
        "        pub fn verify_replay(self, token: AntiReplayToken) -> ZeroRttRequest<ReplayChecked> {\n",
        "            let _ = (self.stream_id, token.0);\n",
        "            todo!()\n",
        "        }\n",
        "    }\n",
        "    impl ZeroRttRequest<ReplayChecked> {\n",
        "        pub const fn dispatch(self) -> u64 { let _ = self.stream_id; todo!() }\n",
        "    }\n",
        "}\n",
        "pub fn dispatch_zero_rtt(_stream_id: u64, _idempotent: bool, _fresh: bool) -> Option<u64> {\n",
        "    if let Some(dummy_token) = quic::issue_anti_replay_token(false, false) {\n",
        "        let dummy_req = quic::ZeroRttRequest::incoming(0);\n",
        "        let dummy_checked = dummy_req.verify_replay(dummy_token);\n",
        "        let _ = dummy_checked.dispatch();\n",
        "    }\n",
        "    todo!()\n",
        "}\n",
    );
    assert_behavioral_bypass_rejected(
        bypass_tmp_root,
        bypass_drills,
        "ex_20_bypass_03",
        "03_quic_zero_rtt_typestate.rs",
        DRILL03_DRIVER,
        bypass_drill03_stub,
        "يجب أن يرفض المشغّل الخارجي التطبيق المعطوب في التدريب 03",
    );

    let bypass_drill04_stub = concat!(
        "#![crate_type = \"lib\"]\n",
        "#![forbid(unsafe_code)]\n",
        "pub mod wireguard {\n",
        "    use core::marker::PhantomData;\n",
        "    mod sealed { pub trait Sealed {} }\n",
        "    pub trait SessionStage: sealed::Sealed {}\n",
        "    pub struct Unauthenticated(());\n",
        "    pub struct Authenticated(());\n",
        "    impl sealed::Sealed for Unauthenticated {}\n",
        "    impl sealed::Sealed for Authenticated {}\n",
        "    impl SessionStage for Unauthenticated {}\n",
        "    impl SessionStage for Authenticated {}\n",
        "    pub struct HandshakeProof(());\n",
        "    pub fn verify_noise_handshake(_allowed: bool) -> Option<HandshakeProof> { todo!() }\n",
        "    pub struct WgSession<S: SessionStage> {\n",
        "        peer_id: u32,\n",
        "        _stage: PhantomData<fn() -> S>,\n",
        "    }\n",
        "    impl WgSession<Unauthenticated> {\n",
        "        pub const fn new_peer(_peer_id: u32) -> Self { todo!() }\n",
        "        pub fn authenticate(self, proof: HandshakeProof) -> WgSession<Authenticated> {\n",
        "            let _ = (self.peer_id, proof.0);\n",
        "            todo!()\n",
        "        }\n",
        "    }\n",
        "    impl WgSession<Authenticated> {\n",
        "        pub const fn forward(self) -> u32 { let _ = self.peer_id; todo!() }\n",
        "    }\n",
        "}\n",
        "pub fn forward_tunnel_packet(_peer_id: u32, _peer_allowed: bool) -> Option<u32> {\n",
        "    if let Some(dummy_proof) = wireguard::verify_noise_handshake(false) {\n",
        "        let dummy_session = wireguard::WgSession::new_peer(0);\n",
        "        let dummy_auth = dummy_session.authenticate(dummy_proof);\n",
        "        let _ = dummy_auth.forward();\n",
        "    }\n",
        "    todo!()\n",
        "}\n",
    );
    assert_behavioral_bypass_rejected(
        bypass_tmp_root,
        bypass_drills,
        "ex_20_bypass_04",
        "04_wireguard_cryptokey_typestate.rs",
        DRILL04_DRIVER,
        bypass_drill04_stub,
        "يجب أن يرفض المشغّل الخارجي التطبيق المعطوب في التدريب 04",
    );
}

fn assert_drill05_06(bypass_tmp_root: &Path, bypass_drills: &Path) {
    let bypass_drill05_stub = concat!(
        "#![crate_type = \"lib\"]\n",
        "#![forbid(unsafe_code)]\n",
        "pub mod access {\n",
        "    use core::marker::PhantomData;\n",
        "    mod sealed { pub trait Sealed {} }\n",
        "    pub trait AccessStage: sealed::Sealed {}\n",
        "    pub struct Unverified(());\n",
        "    pub struct Verified(());\n",
        "    impl sealed::Sealed for Unverified {}\n",
        "    impl sealed::Sealed for Verified {}\n",
        "    impl AccessStage for Unverified {}\n",
        "    impl AccessStage for Verified {}\n",
        "    pub struct AccessProof(());\n",
        "    pub fn verify_identity_and_posture(_valid: bool, _healthy: bool) -> Option<AccessProof> {\n",
        "        todo!()\n",
        "    }\n",
        "    pub struct AccessRequest<S: AccessStage> {\n",
        "        app_id: u32,\n",
        "        _stage: PhantomData<fn() -> S>,\n",
        "    }\n",
        "    impl AccessRequest<Unverified> {\n",
        "        pub const fn incoming(_app_id: u32) -> Self { todo!() }\n",
        "        pub fn verify_access(self, proof: AccessProof) -> AccessRequest<Verified> {\n",
        "            let _ = (self.app_id, proof.0);\n",
        "            todo!()\n",
        "        }\n",
        "    }\n",
        "    impl AccessRequest<Verified> {\n",
        "        pub const fn forward_to_app(self) -> u32 { let _ = self.app_id; todo!() }\n",
        "    }\n",
        "}\n",
        "pub fn proxy_private_app(_app_id: u32, _assertion_valid: bool, _device_healthy: bool) -> Option<u32> {\n",
        "    if let Some(dummy_proof) = access::verify_identity_and_posture(false, false) {\n",
        "        let dummy_req = access::AccessRequest::incoming(0);\n",
        "        let dummy_verified = dummy_req.verify_access(dummy_proof);\n",
        "        let _ = dummy_verified.forward_to_app();\n",
        "    }\n",
        "    todo!()\n",
        "}\n",
    );
    assert_behavioral_bypass_rejected(
        bypass_tmp_root,
        bypass_drills,
        "ex_20_bypass_05",
        "05_zero_trust_access_typestate.rs",
        DRILL05_DRIVER,
        bypass_drill05_stub,
        "يجب أن يرفض المشغّل الخارجي التطبيق المعطوب في التدريب 05",
    );

    let bypass_drill06_stub = concat!(
        "#![crate_type = \"lib\"]\n",
        "#![forbid(unsafe_code)]\n",
        "pub mod s3_sigv4 {\n",
        "    use core::marker::PhantomData;\n",
        "    mod sealed { pub trait Sealed {} }\n",
        "    pub trait SignStage: sealed::Sealed {}\n",
        "    pub struct Unsigned(());\n",
        "    pub struct Authorized(());\n",
        "    impl sealed::Sealed for Unsigned {}\n",
        "    impl sealed::Sealed for Authorized {}\n",
        "    impl SignStage for Unsigned {}\n",
        "    impl SignStage for Authorized {}\n",
        "    pub struct SigV4Grant(());\n",
        "    pub fn verify_sigv4(_sig_valid: bool, _not_expired: bool) -> Option<SigV4Grant> {\n",
        "        todo!()\n",
        "    }\n",
        "    pub struct S3ObjectReq<S: SignStage> {\n",
        "        object_id: u64,\n",
        "        _stage: PhantomData<fn() -> S>,\n",
        "    }\n",
        "    impl S3ObjectReq<Unsigned> {\n",
        "        pub const fn open(_object_id: u64) -> Self { todo!() }\n",
        "        pub fn authorize(self, grant: SigV4Grant) -> S3ObjectReq<Authorized> {\n",
        "            let _ = (self.object_id, grant.0);\n",
        "            todo!()\n",
        "        }\n",
        "    }\n",
        "    impl S3ObjectReq<Authorized> {\n",
        "        pub const fn stream_object(self) -> u64 { let _ = self.object_id; todo!() }\n",
        "    }\n",
        "}\n",
        "pub fn serve_presigned_object(_object_id: u64, _sig_valid: bool, _not_expired: bool) -> Option<u64> {\n",
        "    if let Some(dummy_grant) = s3_sigv4::verify_sigv4(false, false) {\n",
        "        let dummy_req = s3_sigv4::S3ObjectReq::open(0);\n",
        "        let dummy_auth = dummy_req.authorize(dummy_grant);\n",
        "        let _ = dummy_auth.stream_object();\n",
        "    }\n",
        "    todo!()\n",
        "}\n",
    );
    assert_behavioral_bypass_rejected(
        bypass_tmp_root,
        bypass_drills,
        "ex_20_bypass_06",
        "06_s3_presigned_typestate.rs",
        DRILL06_DRIVER,
        bypass_drill06_stub,
        "يجب أن يرفض المشغّل الخارجي التطبيق المعطوب في التدريب 06",
    );
}
