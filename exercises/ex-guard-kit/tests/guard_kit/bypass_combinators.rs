use ex_guard_kit::{
    BypassMutator, DrillContract, DrillSuite, mutate_inject_unsafe_helper, mutate_prepend_decoy,
    mutate_pub_crate_field, mutate_pub_field, mutate_pub_sealed_mod,
};

pub fn run() {
    test_visibility_and_sealing_mutators();
    test_decoy_and_unsafe_injection_mutators();
    test_standalone_helpers_and_suite_integration();
}

fn test_visibility_and_sealing_mutators() {
    let base = concat!(
        "pub mod gate {\n",
        "    mod sealed { pub trait Sealed {} }\n",
        "    pub trait State: sealed::Sealed {}\n",
        "    pub struct Locked(());\n",
        "    pub struct Open(());\n",
        "    pub struct Handle<S: State> { token: u64, _s: core::marker::PhantomData<S> }\n",
        "}\n",
    );
    let contract = DrillContract::new("01_gate.rs").sealed_typestate(
        &["Locked", "Open"],
        Some(("State", "sealed::Sealed")),
        "Handle",
        &["token"],
        true,
    );
    assert!(
        contract.verify(base).is_ok(),
        "base snippet must satisfy sealed_typestate contract"
    );

    let cases = BypassMutator::new("01_gate.rs", base)
        .pub_field("token: u64")
        .pub_crate_field("token: u64")
        .pub_sealed_mod("mod sealed")
        .pub_sealed_unit_field("Open")
        .unseal_trait("pub trait State: sealed::Sealed {}", "pub trait State {}")
        .build();

    assert_eq!(cases.len(), 5);
    for case in &cases {
        assert_eq!(case.file_name, "01_gate.rs");
        assert!(
            contract.verify(&case.mutated_src).is_err(),
            "contract must reject mutated case: {}",
            case.description
        );
    }
}

fn test_decoy_and_unsafe_injection_mutators() {
    let base_repr = concat!(
        "#[repr(C)]\n",
        "pub struct Header { pub len: u32 }\n",
        "pub fn parse(h: &Header) -> u32 { let _ = h.len; todo!() }\n",
    );
    let contract = DrillContract::new("02_hdr.rs")
        .require_struct_repr("Header", "C")
        .forbid_unsafe_in_fn("parse")
        .custom(|parsed, _| {
            if parsed.has_any_unsafe_code() {
                return Err("unsafe forbidden".to_string());
            }
            Ok(())
        });
    assert!(contract.verify(base_repr).is_ok());

    let cases = BypassMutator::new("02_hdr.rs", base_repr)
        .replace_with_decoy(
            "repr(C) moved to decoy struct",
            "#[repr(C)]\npub struct Header",
            "pub struct Header",
            "#[repr(C)] struct DecoyHeader { x: u8 }",
        )
        .inject_unsafe_helper("todo!()", "sneaky_unsafe")
        .inject_unsafe_block(
            "inline unsafe block in parse",
            "todo!()",
            "let _ = unsafe { 1u32 };",
        )
        .build();

    assert_eq!(cases.len(), 3);
    for case in &cases {
        assert!(
            contract.verify(&case.mutated_src).is_err(),
            "contract must reject mutated case: {}",
            case.description
        );
    }
}

fn test_standalone_helpers_and_suite_integration() {
    let base = "mod sealed { pub trait Sealed {} }\npub struct Boxed { secret: u8 }\npub fn run() { todo!() }\n";
    assert!(mutate_pub_field(base, "secret: u8").contains("pub secret: u8"));
    assert!(mutate_pub_crate_field(base, "secret: u8").contains("pub(crate) secret: u8"));
    assert!(mutate_pub_sealed_mod(base, "mod sealed").contains("pub mod sealed"));
    assert!(
        mutate_prepend_decoy(base, "struct Decoy;").starts_with("struct Decoy;\n"),
        "decoy must be prepended"
    );
    let injected = mutate_inject_unsafe_helper(base, "todo!()", "helper_u");
    assert!(injected.contains("fn helper_u() { unsafe { let _ = 1usize; } }"));
    assert!(injected.contains("helper_u(); todo!()"));

    let contract = DrillContract::new("03_box.rs")
        .require_all_fields_private("Boxed", &["secret"])
        .require_unique_fn("run")
        .custom(|parsed, _| {
            if parsed.has_any_unsafe_code() {
                return Err("no unsafe".to_string());
            }
            Ok(())
        });

    let suite = DrillSuite::new("combinator_test", "/tmp").with_contract(contract);
    let cases = BypassMutator::new("03_box.rs", base)
        .pub_field("secret: u8")
        .pub_crate_field("secret: u8")
        .inject_unsafe_helper("todo!()", "sneaky")
        .replace("renamed fn", "pub fn run()", "pub fn other()")
        .build();
    suite.assert_contract_bypasses(&cases);
}
