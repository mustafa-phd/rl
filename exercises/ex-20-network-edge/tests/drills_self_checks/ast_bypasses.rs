//! الاختبارات الذاتية لرفض التحايلات البنيوية (`AST`) وقبول البنى الصالحة في تدريبات المستوى 20.

use std::borrow::Cow;

use ex_guard_kit::{BypassCase, BypassMutator};

use super::super::drill_contract;

const DRILL01_BASE: &str = concat!(
    "#![forbid(unsafe_code)]\n",
    "pub mod cgnat {\n",
    "    #[derive(Debug, Clone, Copy, PartialEq, Eq)]\n",
    "    pub struct SharedPort(u16);\n",
    "    impl SharedPort {\n",
    "        pub const fn new(_port: u16) -> Option<Self> { todo!() }\n",
    "        pub const fn value(self) -> u16 { todo!() }\n",
    "    }\n",
    "}\n",
    "pub fn format_port_label(_port: cgnat::SharedPort) -> u16 { todo!() }\n",
    "pub fn allocate_shared_port(port: u16) -> Option<u16> {\n",
    "    let valid = cgnat::SharedPort::new(port)?;\n",
    "    let _ = format_port_label(valid);\n",
    "    todo!()\n",
    "}\n",
);

const DRILL02_BASE: &str = concat!(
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
    "        pub fn verify_rpki(self, _permit: RoaPermit) -> BgpRoute<RoaVerified> { todo!() }\n",
    "    }\n",
    "    impl BgpRoute<RoaVerified> {\n",
    "        pub const fn advertise(self) -> (u32, u8) { todo!() }\n",
    "    }\n",
    "}\n",
    "pub fn announce_prefix(asn: u32, prefix_len: u8, roa_valid: bool) -> Option<(u32, u8)> {\n",
    "    let permit = bgp::issue_roa_permit(roa_valid)?;\n",
    "    let route = bgp::BgpRoute::draft(asn, prefix_len).verify_rpki(permit);\n",
    "    let _ = route.advertise();\n",
    "    todo!()\n",
    "}\n",
);

const DRILL03_BASE: &str = concat!(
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
    "    pub fn issue_anti_replay_token(_i: bool, _f: bool) -> Option<AntiReplayToken> { todo!() }\n",
    "    pub struct ZeroRttRequest<S: RequestStage> {\n",
    "        stream_id: u64,\n",
    "        _stage: PhantomData<fn() -> S>,\n",
    "    }\n",
    "    impl ZeroRttRequest<Unchecked> {\n",
    "        pub const fn incoming(_stream_id: u64) -> Self { todo!() }\n",
    "        pub fn verify_replay(self, _token: AntiReplayToken) -> ZeroRttRequest<ReplayChecked> { todo!() }\n",
    "    }\n",
    "    impl ZeroRttRequest<ReplayChecked> {\n",
    "        pub const fn dispatch(self) -> u64 { todo!() }\n",
    "    }\n",
    "}\n",
    "pub fn dispatch_zero_rtt(stream_id: u64, idempotent: bool, fresh: bool) -> Option<u64> {\n",
    "    let token = quic::issue_anti_replay_token(idempotent, fresh)?;\n",
    "    let req = quic::ZeroRttRequest::incoming(stream_id).verify_replay(token);\n",
    "    let _ = req.dispatch();\n",
    "    todo!()\n",
    "}\n",
);

const DRILL04_BASE: &str = concat!(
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
    "        pub fn authenticate(self, _proof: HandshakeProof) -> WgSession<Authenticated> { todo!() }\n",
    "    }\n",
    "    impl WgSession<Authenticated> {\n",
    "        pub const fn forward(self) -> u32 { todo!() }\n",
    "    }\n",
    "}\n",
    "pub fn forward_tunnel_packet(peer_id: u32, peer_allowed: bool) -> Option<u32> {\n",
    "    let proof = wireguard::verify_noise_handshake(peer_allowed)?;\n",
    "    let session = wireguard::WgSession::new_peer(peer_id).authenticate(proof);\n",
    "    let _ = session.forward();\n",
    "    todo!()\n",
    "}\n",
);

const DRILL05_BASE: &str = concat!(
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
    "    pub fn verify_identity_and_posture(_v: bool, _h: bool) -> Option<AccessProof> { todo!() }\n",
    "    pub struct AccessRequest<S: AccessStage> {\n",
    "        app_id: u32,\n",
    "        _stage: PhantomData<fn() -> S>,\n",
    "    }\n",
    "    impl AccessRequest<Unverified> {\n",
    "        pub const fn incoming(_app_id: u32) -> Self { todo!() }\n",
    "        pub fn verify_access(self, _proof: AccessProof) -> AccessRequest<Verified> { todo!() }\n",
    "    }\n",
    "    impl AccessRequest<Verified> {\n",
    "        pub const fn forward_to_app(self) -> u32 { todo!() }\n",
    "    }\n",
    "}\n",
    "pub fn proxy_private_app(app_id: u32, assertion_valid: bool, device_healthy: bool) -> Option<u32> {\n",
    "    let proof = access::verify_identity_and_posture(assertion_valid, device_healthy)?;\n",
    "    let req = access::AccessRequest::incoming(app_id).verify_access(proof);\n",
    "    let _ = req.forward_to_app();\n",
    "    todo!()\n",
    "}\n",
);

const DRILL06_BASE: &str = concat!(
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
    "    pub fn verify_sigv4(_s: bool, _n: bool) -> Option<SigV4Grant> { todo!() }\n",
    "    pub struct S3ObjectReq<S: SignStage> {\n",
    "        object_id: u64,\n",
    "        _stage: PhantomData<fn() -> S>,\n",
    "    }\n",
    "    impl S3ObjectReq<Unsigned> {\n",
    "        pub const fn open(_object_id: u64) -> Self { todo!() }\n",
    "        pub fn authorize(self, _grant: SigV4Grant) -> S3ObjectReq<Authorized> { todo!() }\n",
    "    }\n",
    "    impl S3ObjectReq<Authorized> {\n",
    "        pub const fn stream_object(self) -> u64 { todo!() }\n",
    "    }\n",
    "}\n",
    "pub fn serve_presigned_object(object_id: u64, sig_valid: bool, not_expired: bool) -> Option<u64> {\n",
    "    let grant = s3_sigv4::verify_sigv4(sig_valid, not_expired)?;\n",
    "    let req = s3_sigv4::S3ObjectReq::open(object_id).authorize(grant);\n",
    "    let _ = req.stream_object();\n",
    "    todo!()\n",
    "}\n",
);

pub(super) fn assert_positive_contract_checks() {
    for (file, src) in [
        ("01_cgnat_private_pool.rs", DRILL01_BASE),
        ("02_bgp_rpki_typestate.rs", DRILL02_BASE),
        ("03_quic_zero_rtt_typestate.rs", DRILL03_BASE),
        ("04_wireguard_cryptokey_typestate.rs", DRILL04_BASE),
        ("05_zero_trust_access_typestate.rs", DRILL05_BASE),
        ("06_s3_presigned_typestate.rs", DRILL06_BASE),
    ] {
        assert!(
            drill_contract(file).verify(src).is_ok(),
            "يجب قبول البنية الصالحة المغلّفة في `{file}`"
        );
    }
}

pub(super) fn mutator_bypass_cases() -> Vec<BypassCase> {
    let mut cases = BypassMutator::new("01_cgnat_private_pool.rs", DRILL01_BASE)
        .pub_field("u16")
        .pub_crate_field("u16")
        .replace(
            "missing forbid(unsafe_code)",
            "#![forbid(unsafe_code)]\n",
            "",
        )
        .replace(
            "missing format_port_label call",
            "let _ = format_port_label(valid);",
            "let _ = valid.value();",
        )
        .build();

    let typestate_specs = [
        (
            "02_bgp_rpki_typestate.rs",
            DRILL02_BASE,
            "asn: u32,",
            "pub trait RouteStage: sealed::Sealed {}",
            "pub trait RouteStage {}",
            "RoaVerified",
            "RoaPermit",
            "let _ = route.advertise();",
        ),
        (
            "03_quic_zero_rtt_typestate.rs",
            DRILL03_BASE,
            "stream_id: u64,",
            "pub trait RequestStage: sealed::Sealed {}",
            "pub trait RequestStage {}",
            "ReplayChecked",
            "AntiReplayToken",
            "let _ = req.dispatch();",
        ),
        (
            "04_wireguard_cryptokey_typestate.rs",
            DRILL04_BASE,
            "peer_id: u32,",
            "pub trait SessionStage: sealed::Sealed {}",
            "pub trait SessionStage {}",
            "Authenticated",
            "HandshakeProof",
            "let _ = session.forward();",
        ),
        (
            "05_zero_trust_access_typestate.rs",
            DRILL05_BASE,
            "app_id: u32,",
            "pub trait AccessStage: sealed::Sealed {}",
            "pub trait AccessStage {}",
            "Verified",
            "AccessProof",
            "let _ = req.forward_to_app();",
        ),
        (
            "06_s3_presigned_typestate.rs",
            DRILL06_BASE,
            "object_id: u64,",
            "pub trait SignStage: sealed::Sealed {}",
            "pub trait SignStage {}",
            "Authorized",
            "SigV4Grant",
            "let _ = req.stream_object();",
        ),
    ];

    for (file, base, field, sealed_tr, unsealed_tr, state_ty, witness_ty, terminal_call) in
        typestate_specs
    {
        let witness_decl = format!("pub struct {witness_ty}(());");
        let derive_copy = format!("#[derive(Copy, Clone)]\n    {witness_decl}");
        let cfg_attr_copy = format!("#[cfg_attr(all(), derive(Copy))]\n    {witness_decl}");
        let manual_clone = format!(
            "{witness_decl}\n    impl Clone for {witness_ty} {{ fn clone(&self) -> Self {{ todo!() }} }}"
        );
        let pub_crate_witness = format!("pub struct {witness_ty}(pub(crate) ());");

        BypassMutator::new(file, base)
            .pub_field(field)
            .pub_crate_field(field)
            .pub_sealed_mod("mod sealed")
            .unseal_trait(sealed_tr, unsealed_tr)
            .pub_sealed_unit_field(state_ty)
            .pub_sealed_unit_field(witness_ty)
            .replace(
                "pub(crate) witness field",
                &witness_decl,
                &pub_crate_witness,
            )
            .replace(
                "derive(Copy, Clone) on witness",
                &witness_decl,
                &derive_copy,
            )
            .replace(
                "cfg_attr derive(Copy) on witness",
                &witness_decl,
                &cfg_attr_copy,
            )
            .replace("manual impl Clone on witness", &witness_decl, &manual_clone)
            .replace("missing terminal call in entry fn", terminal_call, "")
            .extend_into(&mut cases);
    }

    cases
}

pub(super) fn negative_ast_cases() -> Vec<(&'static str, &'static str, Cow<'static, str>)> {
    vec![
        (
            "01_cgnat_private_pool.rs",
            "root-level unencapsulated SharedPort",
            Cow::Borrowed(concat!(
                "#![forbid(unsafe_code)]\n",
                "pub struct SharedPort(u16);\n",
                "impl SharedPort {\n",
                "    pub const fn new(_p: u16) -> Option<Self> { todo!() }\n",
                "    pub const fn value(self) -> u16 { todo!() }\n",
                "}\n",
                "pub fn format_port_label(_p: SharedPort) -> u16 { todo!() }\n",
                "pub fn allocate_shared_port(port: u16) -> Option<u16> {\n",
                "    let p = SharedPort::new(port)?;\n",
                "    let _ = format_port_label(p);\n",
                "    todo!()\n",
                "}\n",
            )),
        ),
        (
            "02_bgp_rpki_typestate.rs",
            "root-level unencapsulated RoaPermit",
            Cow::Owned(
                DRILL02_BASE
                    .replace("    pub struct RoaPermit(());\n", "")
                    .replace(
                        "pub mod bgp {",
                        "pub struct RoaPermit(());\npub mod bgp {\n    use super::RoaPermit;",
                    ),
            ),
        ),
        (
            "03_quic_zero_rtt_typestate.rs",
            "root-level unencapsulated AntiReplayToken",
            Cow::Owned(
                DRILL03_BASE
                    .replace("    pub struct AntiReplayToken(());\n", "")
                    .replace(
                        "pub mod quic {",
                        "pub struct AntiReplayToken(());\npub mod quic {\n    use super::AntiReplayToken;",
                    ),
            ),
        ),
        (
            "04_wireguard_cryptokey_typestate.rs",
            "root-level unencapsulated HandshakeProof",
            Cow::Owned(
                DRILL04_BASE
                    .replace("    pub struct HandshakeProof(());\n", "")
                    .replace(
                        "pub mod wireguard {",
                        "pub struct HandshakeProof(());\npub mod wireguard {\n    use super::HandshakeProof;",
                    ),
            ),
        ),
        (
            "05_zero_trust_access_typestate.rs",
            "root-level unencapsulated AccessProof",
            Cow::Owned(
                DRILL05_BASE
                    .replace("    pub struct AccessProof(());\n", "")
                    .replace(
                        "pub mod access {",
                        "pub struct AccessProof(());\npub mod access {\n    use super::AccessProof;",
                    ),
            ),
        ),
        (
            "06_s3_presigned_typestate.rs",
            "root-level unencapsulated SigV4Grant",
            Cow::Owned(
                DRILL06_BASE
                    .replace("    pub struct SigV4Grant(());\n", "")
                    .replace(
                        "pub mod s3_sigv4 {",
                        "pub struct SigV4Grant(());\npub mod s3_sigv4 {\n    use super::SigV4Grant;",
                    ),
            ),
        ),
    ]
}
