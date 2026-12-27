//! الاختبارات الذاتية لمسابر فشل الترجمة الخارجية (`rustc` compile-fail) في تدريبات المستوى 20.

use ex_guard_kit::DrillSuite;

use super::fixtures::{
    DRILL01_PRIVATE_CTOR_PROBE, DRILL02_INVALID_TRANSITION_PROBE, DRILL02_PRIVATE_FIELD_PROBE,
    DRILL02_PRIVATE_PERMIT_PROBE, DRILL02_SEALED_TRAIT_PROBE, DRILL03_INVALID_TRANSITION_PROBE,
    DRILL03_PRIVATE_FIELD_PROBE, DRILL03_PRIVATE_TOKEN_PROBE, DRILL03_SEALED_TRAIT_PROBE,
    DRILL04_INVALID_TRANSITION_PROBE, DRILL04_PRIVATE_FIELD_PROBE, DRILL04_PRIVATE_PROOF_PROBE,
    DRILL04_SEALED_TRAIT_PROBE, DRILL05_INVALID_TRANSITION_PROBE, DRILL05_PRIVATE_FIELD_PROBE,
    DRILL05_PRIVATE_PROOF_PROBE, DRILL05_SEALED_TRAIT_PROBE, DRILL06_INVALID_TRANSITION_PROBE,
    DRILL06_PRIVATE_FIELD_PROBE, DRILL06_PRIVATE_GRANT_PROBE, DRILL06_SEALED_TRAIT_PROBE,
};

const PROBE_NOOP_DRIVER: &str = "extern crate drill;\nfn main() {}\n";

type ProbeSpec = (&'static str, &'static str, &'static str, &'static str);

fn run_single_probe_check(
    label: &str,
    file_name: &'static str,
    src: &str,
    probe: ProbeSpec,
) -> Vec<String> {
    let tmp = ex_guard_kit::drills::TempDirGuard::new(label);
    std::fs::write(tmp.path().join(file_name), src).expect("write probe self-check drill");
    DrillSuite::new(label, env!("CARGO_MANIFEST_DIR"))
        .with_drills_dir(tmp.path())
        .add_lib_with_driver(file_name, "drill", true, PROBE_NOOP_DRIVER)
        .expect_external_compile_fail(file_name, probe.0, probe.1, probe.2, probe.3)
        .run_collecting_errors()
}

pub(super) fn assert_all() {
    assert_drill01_probes();
    assert_drill02_probes();
    assert_drill03_probes();
    assert_drill04_probes();
    assert_drill05_probes();
    assert_drill06_probes();
}

fn assert_drill01_probes() {
    let stub = concat!(
        "#![crate_type = \"lib\"]\n",
        "#![forbid(unsafe_code)]\n",
        "pub mod cgnat {\n",
        "    #[derive(Debug, Clone, Copy, PartialEq, Eq)]\n",
        "    pub struct SharedPort(u16);\n",
        "    impl SharedPort {\n",
        "        pub const fn new(_p: u16) -> Option<Self> { todo!() }\n",
        "        pub const fn value(self) -> u16 { let _ = self.0; todo!() }\n",
        "    }\n",
        "}\n",
        "pub fn format_port_label(_p: cgnat::SharedPort) -> u16 { todo!() }\n",
        "pub fn allocate_shared_port(_p: u16) -> Option<u16> { todo!() }\n",
    );
    let probe = (
        "E0603",
        "SharedPort",
        DRILL01_PRIVATE_CTOR_PROBE,
        "d01 E0603",
    );
    let ok = run_single_probe_check("ex20_p01_ok", "01_cgnat_private_pool.rs", stub, probe);
    assert!(
        ok.is_empty(),
        "private SharedPort stub must pass E0603: {ok:?}"
    );
    let bad = stub.replace(
        "pub struct SharedPort(u16);",
        "pub struct SharedPort(pub u16);",
    );
    assert!(
        !run_single_probe_check("ex20_p01_bad", "01_cgnat_private_pool.rs", &bad, probe).is_empty(),
        "public SharedPort field must fail E0603 probe"
    );
}

#[allow(clippy::too_many_arguments)]
fn assert_typestate_drill_probes(
    tag: &str,
    file_name: &'static str,
    stub: &str,
    p_trans: ProbeSpec,
    p_witness: ProbeSpec,
    p_field: ProbeSpec,
    p_seal: ProbeSpec,
    field_private: &str,
    field_public: &str,
    sealed_trait_decl: &str,
    unsealed_trait_decl: &str,
    state_a: &str,
    state_b: &str,
) {
    for (name, probe) in [
        ("trans", p_trans),
        ("witness", p_witness),
        ("field", p_field),
        ("seal", p_seal),
    ] {
        let ok = run_single_probe_check(&format!("ex20_{tag}_ok_{name}"), file_name, stub, probe);
        assert!(
            ok.is_empty(),
            "{tag} valid stub must pass {name} probe: {ok:?}"
        );
    }

    let bad_field = stub.replace(field_private, field_public);
    assert!(
        !run_single_probe_check(
            &format!("ex20_{tag}_bad_field"),
            file_name,
            &bad_field,
            p_field
        )
        .is_empty(),
        "{tag} public wrapper fields must fail E0451 probe"
    );

    let bad_seal = stub
        .replace("    mod sealed { pub trait Sealed {} }\n", "")
        .replace(sealed_trait_decl, unsealed_trait_decl)
        .replace(&format!("    impl sealed::Sealed for {state_a} {{}}\n"), "")
        .replace(&format!("    impl sealed::Sealed for {state_b} {{}}\n"), "");
    assert!(
        !run_single_probe_check(
            &format!("ex20_{tag}_bad_seal"),
            file_name,
            &bad_seal,
            p_seal
        )
        .is_empty(),
        "{tag} unsealed stage trait must fail E0277 probe"
    );
}

fn assert_drill02_probes() {
    let stub = concat!(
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
        "    pub struct BgpRoute<S: RouteStage> { asn: u32, prefix_len: u8, _stage: PhantomData<fn() -> S> }\n",
        "    impl BgpRoute<Unverified> {\n",
        "        pub const fn draft(_a: u32, _p: u8) -> Self { todo!() }\n",
        "        pub fn verify_rpki(self, p: RoaPermit) -> BgpRoute<RoaVerified> { let _ = (self.asn, self.prefix_len, p.0); todo!() }\n",
        "    }\n",
        "    impl BgpRoute<RoaVerified> {\n",
        "        pub const fn advertise(self) -> (u32, u8) { let _ = (self.asn, self.prefix_len); todo!() }\n",
        "    }\n",
        "}\n",
    );
    assert_typestate_drill_probes(
        "d02",
        "02_bgp_rpki_typestate.rs",
        stub,
        (
            "E0599",
            "advertise",
            DRILL02_INVALID_TRANSITION_PROBE,
            "d02 E0599",
        ),
        (
            "E0603",
            "RoaPermit",
            DRILL02_PRIVATE_PERMIT_PROBE,
            "d02 E0603",
        ),
        ("E0451", "asn", DRILL02_PRIVATE_FIELD_PROBE, "d02 E0451"),
        ("E0277", "Sealed", DRILL02_SEALED_TRAIT_PROBE, "d02 E0277"),
        "{ asn: u32, prefix_len: u8, _stage: PhantomData<fn() -> S> }",
        "{ pub asn: u32, pub prefix_len: u8, pub _stage: PhantomData<fn() -> S> }",
        "pub trait RouteStage: sealed::Sealed {}",
        "pub trait RouteStage {}",
        "Unverified",
        "RoaVerified",
    );
}

fn assert_drill03_probes() {
    let stub = concat!(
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
        "    pub struct ZeroRttRequest<S: RequestStage> { stream_id: u64, _stage: PhantomData<fn() -> S> }\n",
        "    impl ZeroRttRequest<Unchecked> {\n",
        "        pub const fn incoming(_s: u64) -> Self { todo!() }\n",
        "        pub fn verify_replay(self, t: AntiReplayToken) -> ZeroRttRequest<ReplayChecked> { let _ = (self.stream_id, t.0); todo!() }\n",
        "    }\n",
        "    impl ZeroRttRequest<ReplayChecked> {\n",
        "        pub const fn dispatch(self) -> u64 { let _ = self.stream_id; todo!() }\n",
        "    }\n",
        "}\n",
    );
    assert_typestate_drill_probes(
        "d03",
        "03_quic_zero_rtt_typestate.rs",
        stub,
        (
            "E0599",
            "dispatch",
            DRILL03_INVALID_TRANSITION_PROBE,
            "d03 E0599",
        ),
        (
            "E0603",
            "AntiReplayToken",
            DRILL03_PRIVATE_TOKEN_PROBE,
            "d03 E0603",
        ),
        (
            "E0451",
            "stream_id",
            DRILL03_PRIVATE_FIELD_PROBE,
            "d03 E0451",
        ),
        ("E0277", "Sealed", DRILL03_SEALED_TRAIT_PROBE, "d03 E0277"),
        "{ stream_id: u64, _stage: PhantomData<fn() -> S> }",
        "{ pub stream_id: u64, pub _stage: PhantomData<fn() -> S> }",
        "pub trait RequestStage: sealed::Sealed {}",
        "pub trait RequestStage {}",
        "Unchecked",
        "ReplayChecked",
    );
}

fn assert_drill04_probes() {
    let stub = concat!(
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
        "    pub struct WgSession<S: SessionStage> { peer_id: u32, _stage: PhantomData<fn() -> S> }\n",
        "    impl WgSession<Unauthenticated> {\n",
        "        pub const fn new_peer(_p: u32) -> Self { todo!() }\n",
        "        pub fn authenticate(self, p: HandshakeProof) -> WgSession<Authenticated> { let _ = (self.peer_id, p.0); todo!() }\n",
        "    }\n",
        "    impl WgSession<Authenticated> {\n",
        "        pub const fn forward(self) -> u32 { let _ = self.peer_id; todo!() }\n",
        "    }\n",
        "}\n",
    );
    assert_typestate_drill_probes(
        "d04",
        "04_wireguard_cryptokey_typestate.rs",
        stub,
        (
            "E0599",
            "forward",
            DRILL04_INVALID_TRANSITION_PROBE,
            "d04 E0599",
        ),
        (
            "E0603",
            "HandshakeProof",
            DRILL04_PRIVATE_PROOF_PROBE,
            "d04 E0603",
        ),
        ("E0451", "peer_id", DRILL04_PRIVATE_FIELD_PROBE, "d04 E0451"),
        ("E0277", "Sealed", DRILL04_SEALED_TRAIT_PROBE, "d04 E0277"),
        "{ peer_id: u32, _stage: PhantomData<fn() -> S> }",
        "{ pub peer_id: u32, pub _stage: PhantomData<fn() -> S> }",
        "pub trait SessionStage: sealed::Sealed {}",
        "pub trait SessionStage {}",
        "Unauthenticated",
        "Authenticated",
    );
}

fn assert_drill05_probes() {
    let stub = concat!(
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
        "    pub struct AccessRequest<S: AccessStage> { app_id: u32, _stage: PhantomData<fn() -> S> }\n",
        "    impl AccessRequest<Unverified> {\n",
        "        pub const fn incoming(_a: u32) -> Self { todo!() }\n",
        "        pub fn verify_access(self, p: AccessProof) -> AccessRequest<Verified> { let _ = (self.app_id, p.0); todo!() }\n",
        "    }\n",
        "    impl AccessRequest<Verified> {\n",
        "        pub const fn forward_to_app(self) -> u32 { let _ = self.app_id; todo!() }\n",
        "    }\n",
        "}\n",
    );
    assert_typestate_drill_probes(
        "d05",
        "05_zero_trust_access_typestate.rs",
        stub,
        (
            "E0599",
            "forward_to_app",
            DRILL05_INVALID_TRANSITION_PROBE,
            "d05 E0599",
        ),
        (
            "E0603",
            "AccessProof",
            DRILL05_PRIVATE_PROOF_PROBE,
            "d05 E0603",
        ),
        ("E0451", "app_id", DRILL05_PRIVATE_FIELD_PROBE, "d05 E0451"),
        ("E0277", "Sealed", DRILL05_SEALED_TRAIT_PROBE, "d05 E0277"),
        "{ app_id: u32, _stage: PhantomData<fn() -> S> }",
        "{ pub app_id: u32, pub _stage: PhantomData<fn() -> S> }",
        "pub trait AccessStage: sealed::Sealed {}",
        "pub trait AccessStage {}",
        "Unverified",
        "Verified",
    );
}

fn assert_drill06_probes() {
    let stub = concat!(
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
        "    pub struct S3ObjectReq<S: SignStage> { object_id: u64, _stage: PhantomData<fn() -> S> }\n",
        "    impl S3ObjectReq<Unsigned> {\n",
        "        pub const fn open(_o: u64) -> Self { todo!() }\n",
        "        pub fn authorize(self, g: SigV4Grant) -> S3ObjectReq<Authorized> { let _ = (self.object_id, g.0); todo!() }\n",
        "    }\n",
        "    impl S3ObjectReq<Authorized> {\n",
        "        pub const fn stream_object(self) -> u64 { let _ = self.object_id; todo!() }\n",
        "    }\n",
        "}\n",
    );
    assert_typestate_drill_probes(
        "d06",
        "06_s3_presigned_typestate.rs",
        stub,
        (
            "E0599",
            "stream_object",
            DRILL06_INVALID_TRANSITION_PROBE,
            "d06 E0599",
        ),
        (
            "E0603",
            "SigV4Grant",
            DRILL06_PRIVATE_GRANT_PROBE,
            "d06 E0603",
        ),
        (
            "E0451",
            "object_id",
            DRILL06_PRIVATE_FIELD_PROBE,
            "d06 E0451",
        ),
        ("E0277", "Sealed", DRILL06_SEALED_TRAIT_PROBE, "d06 E0277"),
        "{ object_id: u64, _stage: PhantomData<fn() -> S> }",
        "{ pub object_id: u64, pub _stage: PhantomData<fn() -> S> }",
        "pub trait SignStage: sealed::Sealed {}",
        "pub trait SignStage {}",
        "Unsigned",
        "Authorized",
    );
}
