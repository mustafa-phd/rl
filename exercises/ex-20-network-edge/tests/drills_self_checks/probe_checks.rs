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
const DEFAULT_TRAIT: &str = "::core::default::Default";

type ProbeSpec = (&'static str, &'static str, &'static str, &'static str);

struct TypestateProbeSpec {
    tag: &'static str,
    file_name: &'static str,
    stub: &'static str,
    p_trans: ProbeSpec,
    p_witness: ProbeSpec,
    p_field: ProbeSpec,
    p_seal: ProbeSpec,
    field_private: &'static str,
    field_public: &'static str,
    stage_trait: &'static str,
    state_a: &'static str,
    state_b: &'static str,
    witness_name: &'static str,
    witness_path: &'static str,
    wrapper_name: &'static str,
    wrapper_path: &'static str,
}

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

fn run_forbid_trait_probe_checks(
    label: &str,
    file_name: &'static str,
    src: &str,
    checks: &[(&'static str, &'static str)],
) -> Vec<String> {
    let tmp = ex_guard_kit::drills::TempDirGuard::new(label);
    std::fs::write(tmp.path().join(file_name), src).expect("write trait probe self-check drill");
    let mut suite = DrillSuite::new(label, env!("CARGO_MANIFEST_DIR"))
        .with_drills_dir(tmp.path())
        .add_lib_with_driver(file_name, "drill", true, PROBE_NOOP_DRIVER);
    for &(type_path, trait_path) in checks {
        suite = suite.forbid_trait_compile_fail(file_name, type_path, trait_path);
    }
    suite.run_collecting_errors()
}

fn inject_inside_module(stub: &str, item: &str) -> String {
    let prefix = stub
        .strip_suffix("}\n")
        .expect("probe stub must end with closing module brace");
    format!("{prefix}    {item}\n}}\n")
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
    let file = "01_cgnat_private_pool.rs";
    let probe = (
        "E0603",
        "SharedPort",
        DRILL01_PRIVATE_CTOR_PROBE,
        "d01 E0603",
    );
    let ok = run_single_probe_check("ex20_p01_ok", file, stub, probe);
    assert!(
        ok.is_empty(),
        "private SharedPort stub must pass E0603: {ok:?}"
    );
    let bad = stub.replace(
        "pub struct SharedPort(u16);",
        "pub struct SharedPort(pub u16);",
    );
    assert!(
        !run_single_probe_check("ex20_p01_bad", file, &bad, probe).is_empty(),
        "public SharedPort field must fail E0603 probe"
    );

    let default_ok = run_forbid_trait_probe_checks(
        "ex20_p01_def_ok",
        file,
        stub,
        &[("cgnat::SharedPort", DEFAULT_TRAIT)],
    );
    assert!(
        default_ok.is_empty(),
        "non-Default SharedPort stub must pass Default probe: {default_ok:?}"
    );
    let bad_default = stub.replace(
        "#[derive(Debug, Clone, Copy, PartialEq, Eq)]",
        "#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]",
    );
    assert!(
        !run_forbid_trait_probe_checks(
            "ex20_p01_def_bad",
            file,
            &bad_default,
            &[("cgnat::SharedPort", DEFAULT_TRAIT)],
        )
        .is_empty(),
        "Default-deriving SharedPort must fail Default compile-fail probe"
    );
}

fn assert_typestate_trait_probes(spec: &TypestateProbeSpec) {
    let tag = spec.tag;
    let file = spec.file_name;
    let ok_traits = run_forbid_trait_probe_checks(
        &format!("ex20_{tag}_ok_traits"),
        file,
        spec.stub,
        &[
            (spec.witness_path, "Copy"),
            (spec.witness_path, "Clone"),
            (spec.witness_path, DEFAULT_TRAIT),
            (spec.wrapper_path, "Copy"),
            (spec.wrapper_path, "Clone"),
        ],
    );
    assert!(
        ok_traits.is_empty(),
        "{tag} valid stub must pass all trait-forbid probes: {ok_traits:?}"
    );

    let witness_decl = format!("pub struct {}(());", spec.witness_name);
    for (suffix, derive_attr, trait_path) in [
        ("wit_copy", "#[derive(Copy, Clone)]", "Copy"),
        ("wit_clone", "#[derive(Clone)]", "Clone"),
        ("wit_default", "#[derive(Default)]", DEFAULT_TRAIT),
    ] {
        let mutated = spec
            .stub
            .replace(&witness_decl, &format!("{derive_attr}\n    {witness_decl}"));
        assert!(
            !run_forbid_trait_probe_checks(
                &format!("ex20_{tag}_bad_{suffix}"),
                file,
                &mutated,
                &[(spec.witness_path, trait_path)],
            )
            .is_empty(),
            "{tag} witness with {derive_attr} must fail {trait_path} compile-fail probe"
        );
    }

    let w_ty = format!("{}<{}>", spec.wrapper_name, spec.state_b);
    let clone_impl = format!("impl Clone for {w_ty} {{ fn clone(&self) -> Self {{ todo!() }} }}");
    let bad_wrap_clone = inject_inside_module(spec.stub, &clone_impl);
    assert!(
        !run_forbid_trait_probe_checks(
            &format!("ex20_{tag}_bad_wrap_clone"),
            file,
            &bad_wrap_clone,
            &[(spec.wrapper_path, "Clone")],
        )
        .is_empty(),
        "{tag} Clone wrapper must fail Clone compile-fail probe"
    );

    let copy_impl = format!(
        "impl Clone for {w_ty} {{ fn clone(&self) -> Self {{ *self }} }}\n    \
         impl Copy for {w_ty} {{}}"
    );
    let bad_wrap_copy = inject_inside_module(spec.stub, &copy_impl);
    assert!(
        !run_forbid_trait_probe_checks(
            &format!("ex20_{tag}_bad_wrap_copy"),
            file,
            &bad_wrap_copy,
            &[(spec.wrapper_path, "Copy")],
        )
        .is_empty(),
        "{tag} Copy wrapper must fail Copy compile-fail probe"
    );
}

fn assert_typestate_drill_probes(spec: &TypestateProbeSpec) {
    let tag = spec.tag;
    let file = spec.file_name;
    for (name, probe) in [
        ("trans", spec.p_trans),
        ("witness", spec.p_witness),
        ("field", spec.p_field),
        ("seal", spec.p_seal),
    ] {
        let ok = run_single_probe_check(&format!("ex20_{tag}_ok_{name}"), file, spec.stub, probe);
        assert!(
            ok.is_empty(),
            "{tag} valid stub must pass {name} probe: {ok:?}"
        );
    }

    let bad_trans = spec.stub.replace(
        &format!("impl {}<{}>", spec.wrapper_name, spec.state_b),
        &format!("impl<S: {}> {}<S>", spec.stage_trait, spec.wrapper_name),
    );
    assert!(
        !run_single_probe_check(
            &format!("ex20_{tag}_bad_trans"),
            file,
            &bad_trans,
            spec.p_trans,
        )
        .is_empty(),
        "{tag} unguarded terminal transition must fail E0599 probe"
    );

    let bad_witness = spec.stub.replace(
        &format!("pub struct {}(());", spec.witness_name),
        &format!("pub struct {}(pub ());", spec.witness_name),
    );
    assert!(
        !run_single_probe_check(
            &format!("ex20_{tag}_bad_witness"),
            file,
            &bad_witness,
            spec.p_witness,
        )
        .is_empty(),
        "{tag} public witness field must fail E0603 probe"
    );

    let bad_field = spec.stub.replace(spec.field_private, spec.field_public);
    assert!(
        !run_single_probe_check(
            &format!("ex20_{tag}_bad_field"),
            file,
            &bad_field,
            spec.p_field,
        )
        .is_empty(),
        "{tag} public wrapper fields must fail E0451 probe"
    );

    let sealed_trait_decl = format!("pub trait {}: sealed::Sealed {{}}", spec.stage_trait);
    let unsealed_trait_decl = format!("pub trait {} {{}}", spec.stage_trait);
    let bad_seal = spec
        .stub
        .replace("    mod sealed { pub trait Sealed {} }\n", "")
        .replace(&sealed_trait_decl, &unsealed_trait_decl)
        .replace(
            &format!("    impl sealed::Sealed for {} {{}}\n", spec.state_a),
            "",
        )
        .replace(
            &format!("    impl sealed::Sealed for {} {{}}\n", spec.state_b),
            "",
        );
    assert!(
        !run_single_probe_check(
            &format!("ex20_{tag}_bad_seal"),
            file,
            &bad_seal,
            spec.p_seal,
        )
        .is_empty(),
        "{tag} unsealed stage trait must fail E0277 probe"
    );

    assert_typestate_trait_probes(spec);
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
    assert_typestate_drill_probes(&TypestateProbeSpec {
        tag: "d02",
        file_name: "02_bgp_rpki_typestate.rs",
        stub,
        p_trans: (
            "E0599",
            "advertise",
            DRILL02_INVALID_TRANSITION_PROBE,
            "d02 E0599",
        ),
        p_witness: (
            "E0603",
            "RoaPermit",
            DRILL02_PRIVATE_PERMIT_PROBE,
            "d02 E0603",
        ),
        p_field: ("E0451", "asn", DRILL02_PRIVATE_FIELD_PROBE, "d02 E0451"),
        p_seal: ("E0277", "Sealed", DRILL02_SEALED_TRAIT_PROBE, "d02 E0277"),
        field_private: "{ asn: u32, prefix_len: u8, _stage: PhantomData<fn() -> S> }",
        field_public: "{ pub asn: u32, pub prefix_len: u8, pub _stage: PhantomData<fn() -> S> }",
        stage_trait: "RouteStage",
        state_a: "Unverified",
        state_b: "RoaVerified",
        witness_name: "RoaPermit",
        witness_path: "bgp::RoaPermit",
        wrapper_name: "BgpRoute",
        wrapper_path: "bgp::BgpRoute<bgp::RoaVerified>",
    });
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
    assert_typestate_drill_probes(&TypestateProbeSpec {
        tag: "d03",
        file_name: "03_quic_zero_rtt_typestate.rs",
        stub,
        p_trans: (
            "E0599",
            "dispatch",
            DRILL03_INVALID_TRANSITION_PROBE,
            "d03 E0599",
        ),
        p_witness: (
            "E0603",
            "AntiReplayToken",
            DRILL03_PRIVATE_TOKEN_PROBE,
            "d03 E0603",
        ),
        p_field: (
            "E0451",
            "stream_id",
            DRILL03_PRIVATE_FIELD_PROBE,
            "d03 E0451",
        ),
        p_seal: ("E0277", "Sealed", DRILL03_SEALED_TRAIT_PROBE, "d03 E0277"),
        field_private: "{ stream_id: u64, _stage: PhantomData<fn() -> S> }",
        field_public: "{ pub stream_id: u64, pub _stage: PhantomData<fn() -> S> }",
        stage_trait: "RequestStage",
        state_a: "Unchecked",
        state_b: "ReplayChecked",
        witness_name: "AntiReplayToken",
        witness_path: "quic::AntiReplayToken",
        wrapper_name: "ZeroRttRequest",
        wrapper_path: "quic::ZeroRttRequest<quic::ReplayChecked>",
    });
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
    assert_typestate_drill_probes(&TypestateProbeSpec {
        tag: "d04",
        file_name: "04_wireguard_cryptokey_typestate.rs",
        stub,
        p_trans: (
            "E0599",
            "forward",
            DRILL04_INVALID_TRANSITION_PROBE,
            "d04 E0599",
        ),
        p_witness: (
            "E0603",
            "HandshakeProof",
            DRILL04_PRIVATE_PROOF_PROBE,
            "d04 E0603",
        ),
        p_field: ("E0451", "peer_id", DRILL04_PRIVATE_FIELD_PROBE, "d04 E0451"),
        p_seal: ("E0277", "Sealed", DRILL04_SEALED_TRAIT_PROBE, "d04 E0277"),
        field_private: "{ peer_id: u32, _stage: PhantomData<fn() -> S> }",
        field_public: "{ pub peer_id: u32, pub _stage: PhantomData<fn() -> S> }",
        stage_trait: "SessionStage",
        state_a: "Unauthenticated",
        state_b: "Authenticated",
        witness_name: "HandshakeProof",
        witness_path: "wireguard::HandshakeProof",
        wrapper_name: "WgSession",
        wrapper_path: "wireguard::WgSession<wireguard::Authenticated>",
    });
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
    assert_typestate_drill_probes(&TypestateProbeSpec {
        tag: "d05",
        file_name: "05_zero_trust_access_typestate.rs",
        stub,
        p_trans: (
            "E0599",
            "forward_to_app",
            DRILL05_INVALID_TRANSITION_PROBE,
            "d05 E0599",
        ),
        p_witness: (
            "E0603",
            "AccessProof",
            DRILL05_PRIVATE_PROOF_PROBE,
            "d05 E0603",
        ),
        p_field: ("E0451", "app_id", DRILL05_PRIVATE_FIELD_PROBE, "d05 E0451"),
        p_seal: ("E0277", "Sealed", DRILL05_SEALED_TRAIT_PROBE, "d05 E0277"),
        field_private: "{ app_id: u32, _stage: PhantomData<fn() -> S> }",
        field_public: "{ pub app_id: u32, pub _stage: PhantomData<fn() -> S> }",
        stage_trait: "AccessStage",
        state_a: "Unverified",
        state_b: "Verified",
        witness_name: "AccessProof",
        witness_path: "access::AccessProof",
        wrapper_name: "AccessRequest",
        wrapper_path: "access::AccessRequest<access::Verified>",
    });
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
    assert_typestate_drill_probes(&TypestateProbeSpec {
        tag: "d06",
        file_name: "06_s3_presigned_typestate.rs",
        stub,
        p_trans: (
            "E0599",
            "stream_object",
            DRILL06_INVALID_TRANSITION_PROBE,
            "d06 E0599",
        ),
        p_witness: (
            "E0603",
            "SigV4Grant",
            DRILL06_PRIVATE_GRANT_PROBE,
            "d06 E0603",
        ),
        p_field: (
            "E0451",
            "object_id",
            DRILL06_PRIVATE_FIELD_PROBE,
            "d06 E0451",
        ),
        p_seal: ("E0277", "Sealed", DRILL06_SEALED_TRAIT_PROBE, "d06 E0277"),
        field_private: "{ object_id: u64, _stage: PhantomData<fn() -> S> }",
        field_public: "{ pub object_id: u64, pub _stage: PhantomData<fn() -> S> }",
        stage_trait: "SignStage",
        state_a: "Unsigned",
        state_b: "Authorized",
        witness_name: "SigV4Grant",
        witness_path: "s3_sigv4::SigV4Grant",
        wrapper_name: "S3ObjectReq",
        wrapper_path: "s3_sigv4::S3ObjectReq<s3_sigv4::Authorized>",
    });
}
