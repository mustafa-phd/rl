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
    "pub fn allocate_shared_port(_port: u16) -> Option<u16> {\n",
    "    let _ = new();\n",
    "    let _ = format_port_label();\n",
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
    "    pub struct BgpRoute<S: RouteStage> {\n",
    "        asn: u32,\n",
    "        prefix_len: u8,\n",
    "        _stage: PhantomData<fn() -> S>,\n",
    "    }\n",
    "    impl BgpRoute<Unverified> {\n",
    "        pub fn verify_rpki(self, _permit: RoaPermit) -> BgpRoute<RoaVerified> { todo!() }\n",
    "    }\n",
    "}\n",
    "pub fn announce_prefix(_asn: u32, _prefix_len: u8, _roa_valid: bool) -> Option<(u32, u8)> {\n",
    "    let _ = issue_roa_permit();\n",
    "    let _ = draft();\n",
    "    let _ = verify_rpki();\n",
    "    let _ = advertise();\n",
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
    "    pub struct ZeroRttRequest<S: RequestStage> {\n",
    "        stream_id: u64,\n",
    "        _stage: PhantomData<fn() -> S>,\n",
    "    }\n",
    "    impl ZeroRttRequest<Unchecked> {\n",
    "        pub fn verify_replay(self, _token: AntiReplayToken) -> ZeroRttRequest<ReplayChecked> { todo!() }\n",
    "    }\n",
    "}\n",
    "pub fn dispatch_zero_rtt(_stream_id: u64, _idempotent: bool, _fresh: bool) -> Option<u64> {\n",
    "    let _ = issue_anti_replay_token();\n",
    "    let _ = incoming();\n",
    "    let _ = verify_replay();\n",
    "    let _ = dispatch();\n",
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
    "    pub struct WgSession<S: SessionStage> {\n",
    "        peer_id: u32,\n",
    "        _stage: PhantomData<fn() -> S>,\n",
    "    }\n",
    "    impl WgSession<Unauthenticated> {\n",
    "        pub fn authenticate(self, _proof: HandshakeProof) -> WgSession<Authenticated> { todo!() }\n",
    "    }\n",
    "}\n",
    "pub fn forward_tunnel_packet(_peer_id: u32, _peer_allowed: bool) -> Option<u32> {\n",
    "    let _ = verify_noise_handshake();\n",
    "    let _ = new_peer();\n",
    "    let _ = authenticate();\n",
    "    let _ = forward();\n",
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
    "    pub struct AccessRequest<S: AccessStage> {\n",
    "        app_id: u32,\n",
    "        _stage: PhantomData<fn() -> S>,\n",
    "    }\n",
    "    impl AccessRequest<Unverified> {\n",
    "        pub fn verify_access(self, _proof: AccessProof) -> AccessRequest<Verified> { todo!() }\n",
    "    }\n",
    "}\n",
    "pub fn proxy_private_app(_app_id: u32, _assertion_valid: bool, _device_healthy: bool) -> Option<u32> {\n",
    "    let _ = verify_identity_and_posture();\n",
    "    let _ = incoming();\n",
    "    let _ = verify_access();\n",
    "    let _ = forward_to_app();\n",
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
    "    pub struct S3ObjectReq<S: SignStage> {\n",
    "        object_id: u64,\n",
    "        _stage: PhantomData<fn() -> S>,\n",
    "    }\n",
    "    impl S3ObjectReq<Unsigned> {\n",
    "        pub fn authorize(self, _grant: SigV4Grant) -> S3ObjectReq<Authorized> { todo!() }\n",
    "    }\n",
    "}\n",
    "pub fn serve_presigned_object(_object_id: u64, _sig_valid: bool, _not_expired: bool) -> Option<u64> {\n",
    "    let _ = verify_sigv4();\n",
    "    let _ = open();\n",
    "    let _ = authorize();\n",
    "    let _ = stream_object();\n",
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
            "derive(Default) on SharedPort",
            "#[derive(Debug, Clone, Copy, PartialEq, Eq)]",
            "#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]",
        )
        .replace(
            "missing forbid(unsafe_code)",
            "#![forbid(unsafe_code)]\n",
            "",
        )
        .replace(
            "missing format_port_label call",
            "let _ = format_port_label();",
            "let _ = placeholder();",
        )
        .build();

    let typestate_specs = [
        (
            "02_bgp_rpki_typestate.rs",
            DRILL02_BASE,
            "asn: u32,",
            "RouteStage",
            "RoaVerified",
            "RoaPermit",
            "BgpRoute",
            "let _ = advertise();",
        ),
        (
            "03_quic_zero_rtt_typestate.rs",
            DRILL03_BASE,
            "stream_id: u64,",
            "RequestStage",
            "ReplayChecked",
            "AntiReplayToken",
            "ZeroRttRequest",
            "let _ = dispatch();",
        ),
        (
            "04_wireguard_cryptokey_typestate.rs",
            DRILL04_BASE,
            "peer_id: u32,",
            "SessionStage",
            "Authenticated",
            "HandshakeProof",
            "WgSession",
            "let _ = forward();",
        ),
        (
            "05_zero_trust_access_typestate.rs",
            DRILL05_BASE,
            "app_id: u32,",
            "AccessStage",
            "Verified",
            "AccessProof",
            "AccessRequest",
            "let _ = forward_to_app();",
        ),
        (
            "06_s3_presigned_typestate.rs",
            DRILL06_BASE,
            "object_id: u64,",
            "SignStage",
            "Authorized",
            "SigV4Grant",
            "S3ObjectReq",
            "let _ = stream_object();",
        ),
    ];

    for (file, base, field, stage_trait, state_ty, witness_ty, wrapper_ty, terminal_call) in
        typestate_specs
    {
        let sealed_tr = format!("pub trait {stage_trait}: sealed::Sealed {{}}");
        let unsealed_tr = format!("pub trait {stage_trait} {{}}");
        let witness_decl = format!("pub struct {witness_ty}(());");
        let derive_copy = format!("#[derive(Copy, Clone)]\n    {witness_decl}");
        let cfg_attr_copy = format!("#[cfg_attr(all(), derive(Copy))]\n    {witness_decl}");
        let derive_default = format!("#[derive(Default)]\n    {witness_decl}");
        let manual_clone = format!(
            "{witness_decl}\n    impl Clone for {witness_ty} {{ fn clone(&self) -> Self {{ todo!() }} }}"
        );
        let wrapper_decl = format!("pub struct {wrapper_ty}<S: {stage_trait}>");
        let wrapper_derive_copy = format!("#[derive(Copy, Clone)]\n    {wrapper_decl}");
        let wrapper_derive_clone = format!("#[derive(Clone)]\n    {wrapper_decl}");
        let wrapper_derive_default = format!("#[derive(Default)]\n    {wrapper_decl}");
        let pub_crate_witness = format!("pub struct {witness_ty}(pub(crate) ());");

        BypassMutator::new(file, base)
            .pub_field(field)
            .pub_crate_field(field)
            .pub_sealed_mod("mod sealed")
            .unseal_trait(&sealed_tr, &unsealed_tr)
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
            .replace("derive(Default) on witness", &witness_decl, &derive_default)
            .replace("manual impl Clone on witness", &witness_decl, &manual_clone)
            .replace(
                "derive(Copy, Clone) on wrapper",
                &wrapper_decl,
                &wrapper_derive_copy,
            )
            .replace(
                "derive(Clone) on wrapper",
                &wrapper_decl,
                &wrapper_derive_clone,
            )
            .replace(
                "derive(Default) on wrapper",
                &wrapper_decl,
                &wrapper_derive_default,
            )
            .replace("missing terminal call in entry fn", terminal_call, "")
            .extend_into(&mut cases);
    }

    cases
}

fn hoist_unit_struct_to_root(base: &str, module: &str, ty: &str) -> Cow<'static, str> {
    let decl = format!("pub struct {ty}(());");
    let indented_decl = format!("    {decl}\n");
    let mod_header = format!("pub mod {module} {{");
    let hoisted = format!("{decl}\n{mod_header}\n    use super::{ty};");
    Cow::Owned(
        base.replace(&indented_decl, "")
            .replace(&mod_header, &hoisted),
    )
}

pub(super) fn negative_ast_cases() -> Vec<(&'static str, &'static str, Cow<'static, str>)> {
    vec![
        (
            "01_cgnat_private_pool.rs",
            "root-level unencapsulated SharedPort",
            Cow::Owned(
                DRILL01_BASE
                    .replace("pub mod cgnat {\n", "")
                    .replace(
                        "\n}\npub fn format_port_label",
                        "\npub fn format_port_label",
                    )
                    .replace("cgnat::", ""),
            ),
        ),
        (
            "02_bgp_rpki_typestate.rs",
            "root-level unencapsulated RoaPermit",
            hoist_unit_struct_to_root(DRILL02_BASE, "bgp", "RoaPermit"),
        ),
        (
            "03_quic_zero_rtt_typestate.rs",
            "root-level unencapsulated AntiReplayToken",
            hoist_unit_struct_to_root(DRILL03_BASE, "quic", "AntiReplayToken"),
        ),
        (
            "04_wireguard_cryptokey_typestate.rs",
            "root-level unencapsulated HandshakeProof",
            hoist_unit_struct_to_root(DRILL04_BASE, "wireguard", "HandshakeProof"),
        ),
        (
            "05_zero_trust_access_typestate.rs",
            "root-level unencapsulated AccessProof",
            hoist_unit_struct_to_root(DRILL05_BASE, "access", "AccessProof"),
        ),
        (
            "06_s3_presigned_typestate.rs",
            "root-level unencapsulated SigV4Grant",
            hoist_unit_struct_to_root(DRILL06_BASE, "s3_sigv4", "SigV4Grant"),
        ),
    ]
}
