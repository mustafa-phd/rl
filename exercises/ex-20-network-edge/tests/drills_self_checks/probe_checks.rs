//! الاختبارات الذاتية لمسابر فشل الترجمة الخارجية (`rustc` compile-fail) في تدريبات المستوى 20.

use ex_guard_kit::DrillSuite;

use super::fixtures::{
    DRILL01_PRIVATE_CTOR_PROBE, DRILL02_INVALID_TRANSITION_PROBE, DRILL02_PRIVATE_FIELD_PROBE,
    DRILL02_PRIVATE_PERMIT_PROBE, DRILL02_SEALED_TRAIT_PROBE,
    DRILL02_TRANSITION_USE_AFTER_MOVE_PROBE, DRILL02_USE_AFTER_MOVE_PROBE,
    DRILL03_INVALID_TRANSITION_PROBE, DRILL03_PRIVATE_FIELD_PROBE, DRILL03_PRIVATE_TOKEN_PROBE,
    DRILL03_SEALED_TRAIT_PROBE, DRILL03_TRANSITION_USE_AFTER_MOVE_PROBE,
    DRILL03_USE_AFTER_MOVE_PROBE, DRILL04_INVALID_TRANSITION_PROBE, DRILL04_PRIVATE_FIELD_PROBE,
    DRILL04_PRIVATE_PROOF_PROBE, DRILL04_SEALED_TRAIT_PROBE,
    DRILL04_TRANSITION_USE_AFTER_MOVE_PROBE, DRILL04_USE_AFTER_MOVE_PROBE,
    DRILL05_INVALID_TRANSITION_PROBE, DRILL05_PRIVATE_FIELD_PROBE, DRILL05_PRIVATE_PROOF_PROBE,
    DRILL05_SEALED_TRAIT_PROBE, DRILL05_TRANSITION_USE_AFTER_MOVE_PROBE,
    DRILL05_USE_AFTER_MOVE_PROBE, DRILL06_INVALID_TRANSITION_PROBE, DRILL06_PRIVATE_FIELD_PROBE,
    DRILL06_PRIVATE_GRANT_PROBE, DRILL06_SEALED_TRAIT_PROBE,
    DRILL06_TRANSITION_USE_AFTER_MOVE_PROBE, DRILL06_USE_AFTER_MOVE_PROBE,
};

const PROBE_NOOP_DRIVER: &str = "extern crate drill;\nfn main() {}\n";
const DEFAULT_TRAIT: &str = "::core::default::Default";

type ProbeSpec = (&'static str, &'static str, &'static str, &'static str);

struct TypestateProbeSpec<'a> {
    tag: &'static str,
    file_name: &'static str,
    stub: &'a str,
    p_trans: ProbeSpec,
    p_witness: ProbeSpec,
    p_field: ProbeSpec,
    p_seal: ProbeSpec,
    p_move: ProbeSpec,
    p_trans_move: ProbeSpec,
    transition_fn: &'static str,
    terminal_fn: &'static str,
    field_private: &'static str,
    field_public: &'static str,
    stage_trait: &'static str,
    state_a: &'static str,
    state_b: &'static str,
    witness_name: &'static str,
    witness_path: &'static str,
    wrapper_name: &'static str,
    wrapper_a_path: &'static str,
    wrapper_b_path: &'static str,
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

#[allow(clippy::too_many_arguments)]
fn build_typestate_stub(
    module: &str,
    stage_trait: &str,
    state_a: &str,
    state_b: &str,
    witness: &str,
    wrapper: &str,
    fields: &str,
    impl_a_body: &str,
    impl_b_body: &str,
) -> String {
    format!(
        "#![crate_type = \"lib\"]\n\
#![forbid(unsafe_code)]\n\
pub mod {module} {{\n\
    use core::marker::PhantomData;\n\
    mod sealed {{ pub trait Sealed {{}} }}\n\
    pub trait {stage_trait}: sealed::Sealed {{}}\n\
    pub struct {state_a}(());\n\
    pub struct {state_b}(());\n\
    impl sealed::Sealed for {state_a} {{}}\n\
    impl sealed::Sealed for {state_b} {{}}\n\
    impl {stage_trait} for {state_a} {{}}\n\
    impl {stage_trait} for {state_b} {{}}\n\
    pub struct {witness}(());\n\
    pub struct {wrapper}<S: {stage_trait}> {fields}\n\
    impl {wrapper}<{state_a}> {{\n\
        {impl_a_body}\n\
    }}\n\
    impl {wrapper}<{state_b}> {{\n\
        {impl_b_body}\n\
    }}\n\
}}\n"
    )
}

pub(super) fn assert_all() {
    assert_drill01_probes();
    assert_typestate_drills();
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

fn assert_typestate_trait_probes(spec: &TypestateProbeSpec<'_>) {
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
            (spec.wrapper_a_path, "Copy"),
            (spec.wrapper_a_path, "Clone"),
            (spec.wrapper_a_path, DEFAULT_TRAIT),
            (spec.wrapper_b_path, "Copy"),
            (spec.wrapper_b_path, "Clone"),
            (spec.wrapper_b_path, DEFAULT_TRAIT),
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

    for (state_tag, state_ty, wrap_path) in [
        ("a", spec.state_a, spec.wrapper_a_path),
        ("b", spec.state_b, spec.wrapper_b_path),
    ] {
        let w_ty = format!("{}<{state_ty}>", spec.wrapper_name);
        let mutations = [
            (
                "clone",
                "Clone",
                format!("impl Clone for {w_ty} {{ fn clone(&self) -> Self {{ todo!() }} }}"),
            ),
            (
                "copy",
                "Copy",
                format!(
                    "impl Clone for {w_ty} {{ fn clone(&self) -> Self {{ *self }} }}\n    \
                     impl Copy for {w_ty} {{}}"
                ),
            ),
            (
                "default",
                DEFAULT_TRAIT,
                format!("impl Default for {w_ty} {{ fn default() -> Self {{ todo!() }} }}"),
            ),
        ];
        for (kind, trait_path, impl_code) in mutations {
            let mutated = inject_inside_module(spec.stub, &impl_code);
            assert!(
                !run_forbid_trait_probe_checks(
                    &format!("ex20_{tag}_bad_wrap_{state_tag}_{kind}"),
                    file,
                    &mutated,
                    &[(wrap_path, trait_path)],
                )
                .is_empty(),
                "{tag} {kind} wrapper<{state_ty}> must fail {trait_path} compile-fail probe"
            );
        }
    }
}

fn assert_typestate_drill_probes(spec: &TypestateProbeSpec<'_>) {
    let tag = spec.tag;
    let file = spec.file_name;
    for (name, probe) in [
        ("trans", spec.p_trans),
        ("witness", spec.p_witness),
        ("field", spec.p_field),
        ("seal", spec.p_seal),
        ("move", spec.p_move),
        ("trans_move", spec.p_trans_move),
    ] {
        let ok = run_single_probe_check(&format!("ex20_{tag}_ok_{name}"), file, spec.stub, probe);
        assert!(
            ok.is_empty(),
            "{tag} valid stub must pass {name} probe: {ok:?}"
        );
    }

    let sealed_decl = format!("pub trait {}: sealed::Sealed {{}}", spec.stage_trait);
    let bad_seal = spec
        .stub
        .replace("    mod sealed { pub trait Sealed {} }\n", "")
        .replace(
            &sealed_decl,
            &format!("pub trait {} {{}}", spec.stage_trait),
        )
        .replace(
            &format!("    impl sealed::Sealed for {} {{}}\n", spec.state_a),
            "",
        )
        .replace(
            &format!("    impl sealed::Sealed for {} {{}}\n", spec.state_b),
            "",
        );
    for (suffix, mutated, probe, msg) in [
        (
            "bad_trans",
            spec.stub.replace(
                &format!("impl {}<{}>", spec.wrapper_name, spec.state_b),
                &format!("impl<S: {}> {}<S>", spec.stage_trait, spec.wrapper_name),
            ),
            spec.p_trans,
            "unguarded terminal transition must fail E0599 probe",
        ),
        (
            "bad_witness",
            spec.stub.replace(
                &format!("pub struct {}(());", spec.witness_name),
                &format!("pub struct {}(pub ());", spec.witness_name),
            ),
            spec.p_witness,
            "public witness field must fail E0603 probe",
        ),
        (
            "bad_field",
            spec.stub.replace(spec.field_private, spec.field_public),
            spec.p_field,
            "public wrapper fields must fail E0451 probe",
        ),
        (
            "bad_seal",
            bad_seal,
            spec.p_seal,
            "unsealed stage trait must fail E0277 probe",
        ),
    ] {
        let errs = run_single_probe_check(&format!("ex20_{tag}_{suffix}"), file, &mutated, probe);
        assert!(!errs.is_empty(), "{tag} {msg}");
    }

    for (kind, from_sig, to_sig, probe) in [
        (
            "bad_move",
            format!("pub const fn {}(self)", spec.terminal_fn),
            format!("pub const fn {}(&self)", spec.terminal_fn),
            spec.p_move,
        ),
        (
            "bad_t_move",
            format!("pub fn {}(self,", spec.transition_fn),
            format!("pub fn {}(&self,", spec.transition_fn),
            spec.p_trans_move,
        ),
    ] {
        let mutated = spec.stub.replace(&from_sig, &to_sig);
        assert_ne!(mutated, spec.stub, "{tag} stub must contain `{from_sig}`");
        let label = format!("ex20_{tag}_{kind}");
        assert!(
            !run_single_probe_check(&label, file, &mutated, probe).is_empty(),
            "{tag} &self receiver ({kind}) must fail E0382 probe"
        );
    }

    assert_typestate_trait_probes(spec);
}

struct DrillRow {
    tag: &'static str,
    file_name: &'static str,
    module: &'static str,
    stage_trait: &'static str,
    state_a: &'static str,
    state_b: &'static str,
    witness: &'static str,
    witness_path: &'static str,
    wrapper: &'static str,
    wrapper_paths: (&'static str, &'static str),
    fields: &'static str,
    field_public: &'static str,
    field_token: &'static str,
    transition_fn: &'static str,
    terminal_fn: &'static str,
    impl_a: &'static str,
    impl_b: &'static str,
    probes: (
        &'static str,
        &'static str,
        &'static str,
        &'static str,
        &'static str,
        &'static str,
    ),
}

const TYPESTATE_ROWS: &[DrillRow] = &[
    DrillRow {
        tag: "d02",
        file_name: "02_bgp_rpki_typestate.rs",
        module: "bgp",
        stage_trait: "RouteStage",
        state_a: "Unverified",
        state_b: "RoaVerified",
        witness: "RoaPermit",
        witness_path: "bgp::RoaPermit",
        wrapper: "BgpRoute",
        wrapper_paths: (
            "bgp::BgpRoute<bgp::Unverified>",
            "bgp::BgpRoute<bgp::RoaVerified>",
        ),
        fields: "{ asn: u32, prefix_len: u8, _stage: PhantomData<fn() -> S> }",
        field_public: "{ pub asn: u32, pub prefix_len: u8, pub _stage: PhantomData<fn() -> S> }",
        field_token: "asn",
        transition_fn: "verify_rpki",
        terminal_fn: "advertise",
        impl_a: "pub const fn draft(_a: u32, _p: u8) -> Self { todo!() }\n        \
                 pub fn verify_rpki(self, p: RoaPermit) -> BgpRoute<RoaVerified> { let _ = (self.asn, self.prefix_len, p.0); todo!() }",
        impl_b: "pub const fn advertise(self) -> (u32, u8) { let _ = (self.asn, self.prefix_len); todo!() }",
        probes: (
            DRILL02_INVALID_TRANSITION_PROBE,
            DRILL02_PRIVATE_PERMIT_PROBE,
            DRILL02_PRIVATE_FIELD_PROBE,
            DRILL02_SEALED_TRAIT_PROBE,
            DRILL02_USE_AFTER_MOVE_PROBE,
            DRILL02_TRANSITION_USE_AFTER_MOVE_PROBE,
        ),
    },
    DrillRow {
        tag: "d03",
        file_name: "03_quic_zero_rtt_typestate.rs",
        module: "quic",
        stage_trait: "RequestStage",
        state_a: "Unchecked",
        state_b: "ReplayChecked",
        witness: "AntiReplayToken",
        witness_path: "quic::AntiReplayToken",
        wrapper: "ZeroRttRequest",
        wrapper_paths: (
            "quic::ZeroRttRequest<quic::Unchecked>",
            "quic::ZeroRttRequest<quic::ReplayChecked>",
        ),
        fields: "{ stream_id: u64, _stage: PhantomData<fn() -> S> }",
        field_public: "{ pub stream_id: u64, pub _stage: PhantomData<fn() -> S> }",
        field_token: "stream_id",
        transition_fn: "verify_replay",
        terminal_fn: "dispatch",
        impl_a: "pub const fn incoming(_s: u64) -> Self { todo!() }\n        \
                 pub fn verify_replay(self, t: AntiReplayToken) -> ZeroRttRequest<ReplayChecked> { let _ = (self.stream_id, t.0); todo!() }",
        impl_b: "pub const fn dispatch(self) -> u64 { let _ = self.stream_id; todo!() }",
        probes: (
            DRILL03_INVALID_TRANSITION_PROBE,
            DRILL03_PRIVATE_TOKEN_PROBE,
            DRILL03_PRIVATE_FIELD_PROBE,
            DRILL03_SEALED_TRAIT_PROBE,
            DRILL03_USE_AFTER_MOVE_PROBE,
            DRILL03_TRANSITION_USE_AFTER_MOVE_PROBE,
        ),
    },
    DrillRow {
        tag: "d04",
        file_name: "04_wireguard_cryptokey_typestate.rs",
        module: "wireguard",
        stage_trait: "SessionStage",
        state_a: "Unauthenticated",
        state_b: "Authenticated",
        witness: "HandshakeProof",
        witness_path: "wireguard::HandshakeProof",
        wrapper: "WgSession",
        wrapper_paths: (
            "wireguard::WgSession<wireguard::Unauthenticated>",
            "wireguard::WgSession<wireguard::Authenticated>",
        ),
        fields: "{ peer_id: u32, _stage: PhantomData<fn() -> S> }",
        field_public: "{ pub peer_id: u32, pub _stage: PhantomData<fn() -> S> }",
        field_token: "peer_id",
        transition_fn: "authenticate",
        terminal_fn: "forward",
        impl_a: "pub const fn new_peer(_p: u32) -> Self { todo!() }\n        \
                 pub fn authenticate(self, p: HandshakeProof) -> WgSession<Authenticated> { let _ = (self.peer_id, p.0); todo!() }",
        impl_b: "pub const fn forward(self) -> u32 { let _ = self.peer_id; todo!() }",
        probes: (
            DRILL04_INVALID_TRANSITION_PROBE,
            DRILL04_PRIVATE_PROOF_PROBE,
            DRILL04_PRIVATE_FIELD_PROBE,
            DRILL04_SEALED_TRAIT_PROBE,
            DRILL04_USE_AFTER_MOVE_PROBE,
            DRILL04_TRANSITION_USE_AFTER_MOVE_PROBE,
        ),
    },
    DrillRow {
        tag: "d05",
        file_name: "05_zero_trust_access_typestate.rs",
        module: "access",
        stage_trait: "AccessStage",
        state_a: "Unverified",
        state_b: "Verified",
        witness: "AccessProof",
        witness_path: "access::AccessProof",
        wrapper: "AccessRequest",
        wrapper_paths: (
            "access::AccessRequest<access::Unverified>",
            "access::AccessRequest<access::Verified>",
        ),
        fields: "{ app_id: u32, _stage: PhantomData<fn() -> S> }",
        field_public: "{ pub app_id: u32, pub _stage: PhantomData<fn() -> S> }",
        field_token: "app_id",
        transition_fn: "verify_access",
        terminal_fn: "forward_to_app",
        impl_a: "pub const fn incoming(_a: u32) -> Self { todo!() }\n        \
                 pub fn verify_access(self, p: AccessProof) -> AccessRequest<Verified> { let _ = (self.app_id, p.0); todo!() }",
        impl_b: "pub const fn forward_to_app(self) -> u32 { let _ = self.app_id; todo!() }",
        probes: (
            DRILL05_INVALID_TRANSITION_PROBE,
            DRILL05_PRIVATE_PROOF_PROBE,
            DRILL05_PRIVATE_FIELD_PROBE,
            DRILL05_SEALED_TRAIT_PROBE,
            DRILL05_USE_AFTER_MOVE_PROBE,
            DRILL05_TRANSITION_USE_AFTER_MOVE_PROBE,
        ),
    },
    DrillRow {
        tag: "d06",
        file_name: "06_s3_presigned_typestate.rs",
        module: "s3_sigv4",
        stage_trait: "SignStage",
        state_a: "Unsigned",
        state_b: "Authorized",
        witness: "SigV4Grant",
        witness_path: "s3_sigv4::SigV4Grant",
        wrapper: "S3ObjectReq",
        wrapper_paths: (
            "s3_sigv4::S3ObjectReq<s3_sigv4::Unsigned>",
            "s3_sigv4::S3ObjectReq<s3_sigv4::Authorized>",
        ),
        fields: "{ object_id: u64, _stage: PhantomData<fn() -> S> }",
        field_public: "{ pub object_id: u64, pub _stage: PhantomData<fn() -> S> }",
        field_token: "object_id",
        transition_fn: "authorize",
        terminal_fn: "stream_object",
        impl_a: "pub const fn open(_o: u64) -> Self { todo!() }\n        \
                 pub fn authorize(self, g: SigV4Grant) -> S3ObjectReq<Authorized> { let _ = (self.object_id, g.0); todo!() }",
        impl_b: "pub const fn stream_object(self) -> u64 { let _ = self.object_id; todo!() }",
        probes: (
            DRILL06_INVALID_TRANSITION_PROBE,
            DRILL06_PRIVATE_GRANT_PROBE,
            DRILL06_PRIVATE_FIELD_PROBE,
            DRILL06_SEALED_TRAIT_PROBE,
            DRILL06_USE_AFTER_MOVE_PROBE,
            DRILL06_TRANSITION_USE_AFTER_MOVE_PROBE,
        ),
    },
];

fn assert_typestate_drills() {
    for row in TYPESTATE_ROWS {
        let stub = build_typestate_stub(
            row.module,
            row.stage_trait,
            row.state_a,
            row.state_b,
            row.witness,
            row.wrapper,
            row.fields,
            row.impl_a,
            row.impl_b,
        );
        assert_typestate_drill_probes(&TypestateProbeSpec {
            tag: row.tag,
            file_name: row.file_name,
            stub: &stub,
            p_trans: ("E0599", row.terminal_fn, row.probes.0, row.tag),
            p_witness: ("E0603", row.witness, row.probes.1, row.tag),
            p_field: ("E0451", row.field_token, row.probes.2, row.tag),
            p_seal: ("E0277", "Sealed", row.probes.3, row.tag),
            p_move: ("E0382", row.terminal_fn, row.probes.4, row.tag),
            p_trans_move: ("E0382", row.transition_fn, row.probes.5, row.tag),
            transition_fn: row.transition_fn,
            terminal_fn: row.terminal_fn,
            field_private: row.fields,
            field_public: row.field_public,
            stage_trait: row.stage_trait,
            state_a: row.state_a,
            state_b: row.state_b,
            witness_name: row.witness,
            witness_path: row.witness_path,
            wrapper_name: row.wrapper,
            wrapper_a_path: row.wrapper_paths.0,
            wrapper_b_path: row.wrapper_paths.1,
        });
    }
}
